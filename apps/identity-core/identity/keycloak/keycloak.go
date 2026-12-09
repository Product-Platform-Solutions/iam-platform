// Package keycloak implements identity.Engine on Keycloak's admin REST API,
// so the app keeps working on Keycloak while the own core is built (ADR 0002).
//
// It signs in as a confidential client with a service account
// (client credentials grant). The realm export gives that account the
// realm-management roles manage-users, view-users, view-realm and view-events.
package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
)

// Config sets up the adapter.
type Config struct {
	// BaseURL is how this service reaches Keycloak, e.g. http://keycloak:8080.
	BaseURL string
	// PublicURL is how browsers reach Keycloak (for StartLogin); defaults to BaseURL.
	PublicURL string
	Realm     string
	// AdminClientID and AdminClientSecret are the service-account client.
	AdminClientID     string
	AdminClientSecret string
	// LoginClientID is the public client the app signs users in with.
	LoginClientID string
	// HTTP is the client to use; nil means one with a 10 s timeout.
	HTTP *http.Client
}

// Engine is the Keycloak adapter.
type Engine struct {
	cfg Config

	mu       sync.Mutex
	token    string
	tokenExp time.Time
}

var _ identity.Engine = (*Engine)(nil)

// New returns an adapter. It does not contact Keycloak until first use.
func New(cfg Config) (*Engine, error) {
	if cfg.BaseURL == "" || cfg.Realm == "" || cfg.AdminClientID == "" || cfg.LoginClientID == "" {
		return nil, errors.New("keycloak: BaseURL, Realm, AdminClientID and LoginClientID are required")
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.PublicURL == "" {
		cfg.PublicURL = cfg.BaseURL
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	return &Engine{cfg: cfg}, nil
}

// Ping checks that Keycloak answers and the service account can sign in.
func (e *Engine) Ping(ctx context.Context) error {
	_, err := e.accessToken(ctx)
	return err
}

func (e *Engine) adminURL(parts ...string) string {
	esc := make([]string, len(parts))
	for i, p := range parts {
		esc[i] = url.PathEscape(p)
	}
	return e.cfg.BaseURL + "/admin/realms/" + url.PathEscape(e.cfg.Realm) + "/" + strings.Join(esc, "/")
}

func (e *Engine) accessToken(ctx context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token != "" && time.Now().Before(e.tokenExp) {
		return e.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		e.cfg.BaseURL+"/realms/"+url.PathEscape(e.cfg.Realm)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", wrap(identity.CodeInternal, "building token request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(e.cfg.AdminClientID), url.QueryEscape(e.cfg.AdminClientSecret)) // RFC 6749 2.3.1
	resp, err := e.cfg.HTTP.Do(req)
	if err != nil {
		return "", wrap(identity.CodeUnavailable, "Keycloak is unreachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", wrap(identity.CodeUnavailable, "Keycloak refused the service account", fmt.Errorf("status %d: %s", resp.StatusCode, b))
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil || tr.AccessToken == "" {
		return "", wrap(identity.CodeUnavailable, "bad token response from Keycloak", err)
	}
	e.token = tr.AccessToken
	// Renew 30 s early so a token never expires mid-request.
	e.tokenExp = time.Now().Add(time.Duration(max(tr.ExpiresIn-30, 5)) * time.Second)
	return e.token, nil
}

// do sends one admin API request. out may be nil. It returns the response
// headers for callers that need Location.
func (e *Engine) do(ctx context.Context, method, u string, in, out any) (http.Header, error) {
	tok, err := e.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, wrap(identity.CodeInternal, "encoding request", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, wrap(identity.CodeInternal, "building request", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.cfg.HTTP.Do(req)
	if err != nil {
		return nil, wrap(identity.CodeUnavailable, "Keycloak is unreachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		e.mu.Lock()
		e.token = ""
		e.mu.Unlock()
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, statusError(resp.StatusCode, b)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
			return nil, wrap(identity.CodeUnavailable, "bad response from Keycloak", err)
		}
	}
	return resp.Header, nil
}

func wrap(code identity.Code, msg string, err error) error {
	return &identity.Error{Code: code, Message: msg, Err: err}
}

func statusError(status int, body []byte) error {
	var kc struct {
		Error            string `json:"error"`
		ErrorMessage     string `json:"errorMessage"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &kc)
	msg := strings.TrimSpace(kc.ErrorMessage + " " + kc.ErrorDescription + " " + kc.Error)
	if msg == "" {
		msg = http.StatusText(status)
	}
	cause := fmt.Errorf("keycloak status %d", status)
	switch {
	case status == http.StatusBadRequest:
		return wrap(identity.CodeInvalidArgument, msg, cause)
	case status == http.StatusNotFound:
		return wrap(identity.CodeNotFound, msg, cause)
	case status == http.StatusConflict:
		return wrap(identity.CodeConflict, msg, cause)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return wrap(identity.CodeUnavailable, "the service account lacks access: "+msg, cause)
	case status >= 500:
		return wrap(identity.CodeUnavailable, msg, cause)
	default:
		return wrap(identity.CodeInternal, msg, cause)
	}
}

type kcUser struct {
	ID               string `json:"id,omitempty"`
	Username         string `json:"username"`
	Email            string `json:"email,omitempty"`
	FirstName        string `json:"firstName,omitempty"`
	LastName         string `json:"lastName,omitempty"`
	Enabled          bool   `json:"enabled"`
	EmailVerified    bool   `json:"emailVerified"`
	CreatedTimestamp int64  `json:"createdTimestamp,omitempty"`
}

func (u kcUser) toUser() identity.User {
	return identity.User{ID: u.ID, Username: u.Username, Email: u.Email, FirstName: u.FirstName, LastName: u.LastName,
		Enabled: u.Enabled, CreatedAt: time.UnixMilli(u.CreatedTimestamp).UTC()}
}

// CreateUser implements identity.Engine.
func (e *Engine) CreateUser(ctx context.Context, in identity.NewUser) (identity.User, error) {
	if err := in.Validate(); err != nil {
		return identity.User{}, err
	}
	h, err := e.do(ctx, http.MethodPost, e.adminURL("users"),
		kcUser{Username: in.Username, Email: in.Email, FirstName: in.FirstName, LastName: in.LastName, Enabled: in.Enabled}, nil)
	if err != nil {
		return identity.User{}, err
	}
	id := path.Base(h.Get("Location"))
	if id == "" || id == "." || id == "/" {
		return identity.User{}, wrap(identity.CodeInternal, "Keycloak did not return the new user's ID", nil)
	}
	return e.GetUser(ctx, id)
}

// GetUser implements identity.Engine.
func (e *Engine) GetUser(ctx context.Context, userID string) (identity.User, error) {
	if userID == "" {
		return identity.User{}, identity.Errorf(identity.CodeNotFound, "user not found")
	}
	var u kcUser
	if _, err := e.do(ctx, http.MethodGet, e.adminURL("users", userID), nil, &u); err != nil {
		return identity.User{}, err
	}
	return u.toUser(), nil
}

type kcRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AssignRole implements identity.Engine. Keycloak treats a repeat grant as a no-op.
func (e *Engine) AssignRole(ctx context.Context, userID, role string) error {
	if err := identity.ValidateRole(role); err != nil {
		return err
	}
	if _, err := e.GetUser(ctx, userID); err != nil {
		return err
	}
	var r kcRole
	if _, err := e.do(ctx, http.MethodGet, e.adminURL("roles", role), nil, &r); err != nil {
		if identity.CodeOf(err) == identity.CodeNotFound {
			return identity.Errorf(identity.CodeNotFound, "role %q does not exist", role)
		}
		return err
	}
	_, err := e.do(ctx, http.MethodPost, e.adminURL("users", userID, "role-mappings", "realm"), []kcRole{r}, nil)
	return err
}

// UserRoles implements identity.Engine. Keycloak's built-in
// default-roles-<realm> composite is left out: it is not a granted role.
func (e *Engine) UserRoles(ctx context.Context, userID string) ([]string, error) {
	if userID == "" {
		return nil, identity.Errorf(identity.CodeNotFound, "user not found")
	}
	var roles []kcRole
	if _, err := e.do(ctx, http.MethodGet, e.adminURL("users", userID, "role-mappings", "realm"), nil, &roles); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if r.Name != "default-roles-"+strings.ToLower(e.cfg.Realm) {
			out = append(out, r.Name)
		}
	}
	slices.Sort(out)
	return out, nil
}

type kcEvent struct {
	Time      int64             `json:"time"`
	Type      string            `json:"type"`
	UserID    string            `json:"userId"`
	IPAddress string            `json:"ipAddress"`
	Details   map[string]string `json:"details"`
}

type kcAdminEvent struct {
	ID            string `json:"id"`
	Time          int64  `json:"time"`
	OperationType string `json:"operationType"`
	ResourceType  string `json:"resourceType"`
	ResourcePath  string `json:"resourcePath"`
	AuthDetails   struct {
		UserID    string `json:"userId"`
		IPAddress string `json:"ipAddress"`
	} `json:"authDetails"`
}

var userEventTypes = map[identity.AuditEventType]bool{identity.EventLogin: true, identity.EventLoginError: true, identity.EventLogout: true}

// AuditEvents implements identity.Engine. Sign-in events come from
// Keycloak's user events, user and role changes from its admin events.
// Keycloak must have both enabled (the realm export does).
func (e *Engine) AuditEvents(ctx context.Context, q identity.AuditQuery) ([]identity.AuditEvent, error) {
	q, err := q.Validate()
	if err != nil {
		return nil, err
	}
	want := func(t identity.AuditEventType) bool { return len(q.Types) == 0 || slices.Contains(q.Types, t) }
	fetch := strconv.Itoa(min(q.Limit*5, 5000)) // filtered client-side below
	var out []identity.AuditEvent

	if want(identity.EventLogin) || want(identity.EventLoginError) || want(identity.EventLogout) {
		v := url.Values{"max": {fetch}}
		if q.UserID != "" {
			v.Set("user", q.UserID)
		}
		var evs []kcEvent
		if _, err := e.do(ctx, http.MethodGet, e.adminURL("events")+"?"+v.Encode(), nil, &evs); err != nil {
			return nil, err
		}
		for i, ev := range evs {
			t := identity.AuditEventType(ev.Type)
			if !userEventTypes[t] || !want(t) {
				continue
			}
			out = append(out, identity.AuditEvent{ID: "ev-" + strconv.FormatInt(ev.Time, 10) + "-" + strconv.Itoa(i),
				Time: time.UnixMilli(ev.Time).UTC(), Type: t, UserID: ev.UserID, IP: ev.IPAddress, Details: ev.Details})
		}
	}
	if want(identity.EventUserCreated) || want(identity.EventRoleAssigned) {
		v := url.Values{"max": {fetch}, "resourceTypes": {"USER", "REALM_ROLE_MAPPING"}}
		var evs []kcAdminEvent
		if _, err := e.do(ctx, http.MethodGet, e.adminURL("admin-events")+"?"+v.Encode(), nil, &evs); err != nil {
			return nil, err
		}
		for i, ev := range evs {
			t, userID := mapAdminEvent(ev)
			if t == "" || !want(t) || q.UserID != "" && userID != q.UserID {
				continue
			}
			id := ev.ID
			if id == "" {
				id = "admin-" + strconv.FormatInt(ev.Time, 10) + "-" + strconv.Itoa(i)
			}
			out = append(out, identity.AuditEvent{ID: id, Time: time.UnixMilli(ev.Time).UTC(), Type: t, UserID: userID,
				IP: ev.AuthDetails.IPAddress, Details: map[string]string{"actor": ev.AuthDetails.UserID}})
		}
	}
	filtered := out[:0]
	for _, ev := range out {
		if !q.From.IsZero() && ev.Time.Before(q.From) || !q.To.IsZero() && ev.Time.After(q.To) {
			continue
		}
		filtered = append(filtered, ev)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].Time.After(filtered[j].Time) })
	if len(filtered) > q.Limit {
		filtered = filtered[:q.Limit]
	}
	return filtered, nil
}

// mapAdminEvent turns a Keycloak admin event into an audit type and the
// subject user's ID. Paths look like users/<id> and users/<id>/role-mappings/realm.
func mapAdminEvent(ev kcAdminEvent) (identity.AuditEventType, string) {
	parts := strings.Split(ev.ResourcePath, "/")
	if len(parts) < 2 || parts[0] != "users" || ev.OperationType != "CREATE" {
		return "", ""
	}
	switch {
	case ev.ResourceType == "USER" && len(parts) == 2:
		return identity.EventUserCreated, parts[1]
	case ev.ResourceType == "REALM_ROLE_MAPPING":
		return identity.EventRoleAssigned, parts[1]
	}
	return "", ""
}

// StartLogin implements identity.Engine.
func (e *Engine) StartLogin(_ context.Context, in identity.LoginRequest) (identity.LoginStart, error) {
	return memory.BuildAuthorizationURL(e.cfg.PublicURL+"/realms/"+url.PathEscape(e.cfg.Realm)+"/protocol/openid-connect/auth", e.cfg.LoginClientID, in)
}
