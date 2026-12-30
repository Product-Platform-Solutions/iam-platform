// Package memory is an in-memory identity.Engine. It is the reference
// implementation of the interface contract and a test double for the app.
// It is not the own core: it signs nothing and keeps no state across restarts.
package memory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
)

// Config sets up an Engine.
type Config struct {
	// AuthorizationEndpoint is where StartLogin sends the browser.
	AuthorizationEndpoint string
	ClientID              string
	// Roles that exist. AssignRole rejects any other role.
	Roles []string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Engine implements identity.Engine in memory.
type Engine struct {
	cfg   Config
	mu    sync.Mutex
	users map[string]identity.User
	roles map[string]map[string]bool // userID -> role set
	audit []identity.AuditEvent
}

var _ identity.Engine = (*Engine)(nil)

// New returns an empty Engine.
func New(cfg Config) *Engine {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Engine{cfg: cfg, users: map[string]identity.User{}, roles: map[string]map[string]bool{}}
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error on supported platforms
	return hex.EncodeToString(b)
}

func (e *Engine) record(t identity.AuditEventType, userID string, details map[string]string) {
	e.audit = append(e.audit, identity.AuditEvent{ID: newID(), Time: e.cfg.Now().UTC(), Type: t, UserID: userID, Details: details})
}

// Seed adds a user with a fixed ID (for example the subject an OpenID
// provider gives them) and the roles named, which must exist. It is for
// start-up data, not for the API.
func (e *Engine) Seed(u identity.User, roles ...string) error {
	if u.ID == "" || u.Username == "" {
		return identity.Errorf(identity.CodeInvalidArgument, "a seeded user needs an ID and a username")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.users[u.ID]; ok {
		return identity.Errorf(identity.CodeConflict, "user %s already exists", u.ID)
	}
	set := map[string]bool{}
	for _, r := range roles {
		if !slices.Contains(e.cfg.Roles, r) {
			return identity.Errorf(identity.CodeInvalidArgument, "role %q does not exist", r)
		}
		set[r] = true
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = e.cfg.Now().UTC()
	}
	e.users[u.ID] = u
	e.roles[u.ID] = set
	e.record(identity.EventUserCreated, u.ID, map[string]string{"username": u.Username, "source": "seed"})
	return nil
}

// CreateUser implements identity.Engine.
func (e *Engine) CreateUser(_ context.Context, in identity.NewUser) (identity.User, error) {
	if err := in.Validate(); err != nil {
		return identity.User{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, u := range e.users {
		if u.Username == in.Username {
			return identity.User{}, identity.Errorf(identity.CodeConflict, "username %q is taken", in.Username)
		}
		if u.Email == in.Email {
			return identity.User{}, identity.Errorf(identity.CodeConflict, "email is already in use")
		}
	}
	u := identity.User{ID: newID(), Username: in.Username, Email: in.Email, FirstName: in.FirstName,
		LastName: in.LastName, Enabled: in.Enabled, CreatedAt: e.cfg.Now().UTC()}
	e.users[u.ID] = u
	e.roles[u.ID] = map[string]bool{}
	e.record(identity.EventUserCreated, u.ID, map[string]string{"username": u.Username})
	return u, nil
}

// GetUser implements identity.Engine.
func (e *Engine) GetUser(_ context.Context, userID string) (identity.User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok {
		return identity.User{}, identity.Errorf(identity.CodeNotFound, "user not found")
	}
	return u, nil
}

// AssignRole implements identity.Engine.
func (e *Engine) AssignRole(_ context.Context, userID, role string) error {
	if err := identity.ValidateRole(role); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	set, ok := e.roles[userID]
	if !ok {
		return identity.Errorf(identity.CodeNotFound, "user not found")
	}
	if !slices.Contains(e.cfg.Roles, role) {
		return identity.Errorf(identity.CodeNotFound, "role %q does not exist", role)
	}
	if !set[role] {
		set[role] = true
		e.record(identity.EventRoleAssigned, userID, map[string]string{"role": role})
	}
	return nil
}

// UserRoles implements identity.Engine.
func (e *Engine) UserRoles(_ context.Context, userID string) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	set, ok := e.roles[userID]
	if !ok {
		return nil, identity.Errorf(identity.CodeNotFound, "user not found")
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	slices.Sort(out)
	return out, nil
}

// AuditEvents implements identity.Engine.
func (e *Engine) AuditEvents(_ context.Context, q identity.AuditQuery) ([]identity.AuditEvent, error) {
	q, err := q.Validate()
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []identity.AuditEvent
	for i := len(e.audit) - 1; i >= 0 && len(out) < q.Limit; i-- {
		ev := e.audit[i]
		if q.UserID != "" && ev.UserID != q.UserID ||
			len(q.Types) > 0 && !slices.Contains(q.Types, ev.Type) ||
			!q.From.IsZero() && ev.Time.Before(q.From) ||
			!q.To.IsZero() && ev.Time.After(q.To) {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

// StartLogin implements identity.Engine.
func (e *Engine) StartLogin(_ context.Context, in identity.LoginRequest) (identity.LoginStart, error) {
	return BuildAuthorizationURL(e.cfg.AuthorizationEndpoint, e.cfg.ClientID, in)
}

// BuildAuthorizationURL validates the request and builds an OpenID Connect
// authorization request URL (code flow, PKCE S256). Engines share it.
func BuildAuthorizationURL(endpoint, clientID string, in identity.LoginRequest) (identity.LoginStart, error) {
	in, err := in.Validate()
	if err != nil {
		return identity.LoginStart{}, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || !u.IsAbs() {
		return identity.LoginStart{}, &identity.Error{Code: identity.CodeInternal, Message: "authorization endpoint is not configured", Err: err}
	}
	v := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {in.RedirectURI},
		"scope":                 {in.Scope},
		"state":                 {in.State},
		"code_challenge":        {in.CodeChallenge},
		"code_challenge_method": {"S256"},
	}
	if in.Nonce != "" {
		v.Set("nonce", in.Nonce)
	}
	u.RawQuery = v.Encode()
	return identity.LoginStart{AuthorizationURL: u.String()}, nil
}
