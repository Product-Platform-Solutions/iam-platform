// Package identitytest is the contract every identity.Engine must pass.
// Any new engine runs Run against itself; if it passes, the app works on it
// without code changes.
package identitytest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
)

// Options describe the engine under test.
type Options struct {
	// ExistingRoles are two roles that exist in the engine.
	ExistingRoles [2]string
	// ClientID the engine puts in authorization URLs.
	ClientID string
	// AuditDelay is how long audit events may take to appear (0 = immediate).
	AuditDelay time.Duration
}

func unique(prefix string) string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func wantCode(t *testing.T, err error, want identity.Code) {
	t.Helper()
	if got := identity.CodeOf(err); got != want {
		t.Fatalf("error code = %q (%v), want %q", got, err, want)
	}
}

// Run runs the contract suite against e.
func Run(t *testing.T, e identity.Engine, o Options) {
	ctx := context.Background()
	name := unique("ct-")
	in := identity.NewUser{Username: name, Email: name + "@example.test", FirstName: "Contract", LastName: "Test", Enabled: true}

	var user identity.User
	t.Run("CreateUser returns the user", func(t *testing.T) {
		u, err := e.CreateUser(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if u.ID == "" || u.Username != in.Username || u.Email != in.Email || !u.Enabled {
			t.Fatalf("got %+v for input %+v", u, in)
		}
		user = u
	})
	if user.ID == "" {
		t.Fatal("cannot continue without a user")
	}
	t.Run("GetUser finds it", func(t *testing.T) {
		u, err := e.GetUser(ctx, user.ID)
		if err != nil || u.Username != in.Username {
			t.Fatalf("got %+v, %v", u, err)
		}
	})
	t.Run("duplicate username is a conflict", func(t *testing.T) {
		dup := in
		dup.Email = unique("other-") + "@example.test"
		_, err := e.CreateUser(ctx, dup)
		wantCode(t, err, identity.CodeConflict)
	})
	t.Run("invalid input is rejected", func(t *testing.T) {
		_, err := e.CreateUser(ctx, identity.NewUser{Username: "Bad Name", Email: "x@example.test"})
		wantCode(t, err, identity.CodeInvalidArgument)
	})
	t.Run("unknown user is not found", func(t *testing.T) {
		_, err := e.GetUser(ctx, "00000000-0000-0000-0000-000000000000")
		wantCode(t, err, identity.CodeNotFound)
	})
	t.Run("AssignRole grants, is idempotent, and lists sorted", func(t *testing.T) {
		r0, r1 := o.ExistingRoles[0], o.ExistingRoles[1]
		for _, r := range []string{r1, r0, r1} {
			if err := e.AssignRole(ctx, user.ID, r); err != nil {
				t.Fatalf("AssignRole(%q): %v", r, err)
			}
		}
		roles, err := e.UserRoles(ctx, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{r0, r1}
		if r1 < r0 {
			want = []string{r1, r0}
		}
		if len(roles) != 2 || roles[0] != want[0] || roles[1] != want[1] {
			t.Fatalf("roles = %v, want %v", roles, want)
		}
	})
	t.Run("AssignRole rejects an unknown role", func(t *testing.T) {
		wantCode(t, e.AssignRole(ctx, user.ID, unique("no-such-role-")), identity.CodeNotFound)
	})
	t.Run("AssignRole rejects an unknown user", func(t *testing.T) {
		wantCode(t, e.AssignRole(ctx, "00000000-0000-0000-0000-000000000000", o.ExistingRoles[0]), identity.CodeNotFound)
	})
	t.Run("audit trail records the user's creation", func(t *testing.T) {
		deadline := time.Now().Add(o.AuditDelay)
		for {
			evs, err := e.AuditEvents(ctx, identity.AuditQuery{UserID: user.ID, Types: []identity.AuditEventType{identity.EventUserCreated}})
			if err != nil {
				t.Fatal(err)
			}
			if len(evs) > 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("no USER_CREATED event for the new user")
			}
			time.Sleep(500 * time.Millisecond)
		}
	})
	t.Run("audit query rejects a bad limit", func(t *testing.T) {
		_, err := e.AuditEvents(ctx, identity.AuditQuery{Limit: identity.MaxAuditLimit + 1})
		wantCode(t, err, identity.CodeInvalidArgument)
	})
	t.Run("StartLogin builds a PKCE authorization URL", func(t *testing.T) {
		req := identity.LoginRequest{RedirectURI: "http://localhost:5173/callback", State: unique("state-0123456789"),
			CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256"}
		ls, err := e.StartLogin(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(ls.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		for k, want := range map[string]string{"response_type": "code", "client_id": o.ClientID, "redirect_uri": req.RedirectURI,
			"state": req.State, "code_challenge": req.CodeChallenge, "code_challenge_method": "S256", "scope": "openid"} {
			if q.Get(k) != want {
				t.Errorf("%s = %q, want %q", k, q.Get(k), want)
			}
		}
	})
	t.Run("StartLogin refuses plain PKCE", func(t *testing.T) {
		_, err := e.StartLogin(ctx, identity.LoginRequest{RedirectURI: "http://localhost:5173/callback", State: "0123456789abcdefgh",
			CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "plain"})
		wantCode(t, err, identity.CodeInvalidArgument)
	})
}
