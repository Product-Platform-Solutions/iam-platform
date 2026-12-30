package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/keycloak"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/server"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestSetup(t *testing.T) {
	e, auth, checks, err := setup(env(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.(*memory.Engine); !ok || len(checks) != 0 {
		t.Fatalf("default engine %T, checks %v", e, checks)
	}
	if _, err := auth.Subject(context.Background(), "t"); identity.CodeOf(err) != identity.CodeUnauthenticated {
		t.Errorf("memory without issuer must reject tokens: %v", err)
	}

	e, auth, checks, err = setup(env(map[string]string{
		"ENGINE": "keycloak", "KEYCLOAK_URL": "http://keycloak:8080/", "KEYCLOAK_ADMIN_CLIENT_SECRET": "s",
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.(*keycloak.Engine); !ok || checks["keycloak"] == nil {
		t.Fatalf("engine %T, checks %v", e, checks)
	}
	if ui, ok := auth.(*server.UserInfoAuth); !ok || ui.Issuer != "http://keycloak:8080/realms/iam-platform" {
		t.Errorf("auth %#v", auth)
	}
}

func TestSetupRejects(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"unknown engine":       {"ENGINE": "ldap"},
		"keycloak without URL": {"ENGINE": "keycloak"},
	} {
		if _, _, _, err := setup(env(m), nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNewProvider(t *testing.T) {
	ctx, log := context.Background(), slog.New(slog.DiscardHandler)
	newProvider := func(getenv func(string) string) (*oidc.Provider, error) { return newProvider(ctx, log, getenv) }
	p, err := newProvider(env(nil))
	if err != nil || p.Metadata().Issuer != "http://localhost:8081" {
		t.Fatalf("default issuer: %v %v", err, p)
	}
	p, err = newProvider(env(map[string]string{"ISSUER": "https://id.example.com/t1"}))
	if err != nil || p.Metadata().TokenEndpoint != "https://id.example.com/t1/oauth2/token" {
		t.Fatalf("derived URLs: %v", err)
	}
	for _, bad := range []string{"http://id.example.com", "https://id.example.com/"} {
		if _, err := newProvider(env(map[string]string{"ISSUER": bad})); err == nil {
			t.Errorf("ISSUER %q accepted", bad)
		}
	}
	kek := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	if _, err := newProvider(env(map[string]string{"KEY_ENCRYPTION_KEY": kek})); err != nil {
		t.Errorf("valid KEY_ENCRYPTION_KEY: %v", err)
	}
	for _, bad := range []string{"short", "AAECAwQFBgcICQoLDA0ODw=="} {
		if _, err := newProvider(env(map[string]string{"KEY_ENCRYPTION_KEY": bad})); err == nil {
			t.Errorf("KEY_ENCRYPTION_KEY %q accepted", bad)
		}
	}
}

func TestRotationPolicy(t *testing.T) {
	r, err := rotationPolicy(env(nil))
	if err != nil || r.After != 720*time.Hour || r.Overlap != 24*time.Hour {
		t.Fatalf("defaults %+v %v", r, err)
	}
	r, err = rotationPolicy(env(map[string]string{"KEY_ROTATE_AFTER": "168h", "KEY_OVERLAP": "2h"}))
	if err != nil || r.After != 168*time.Hour || r.Overlap != 2*time.Hour {
		t.Fatalf("set %+v %v", r, err)
	}
	for _, m := range []map[string]string{{"KEY_OVERLAP": "5m"}, {"KEY_ROTATE_AFTER": "1h"}, {"KEY_OVERLAP": "soon"}} {
		if _, err := rotationPolicy(env(m)); err == nil {
			t.Errorf("%v accepted", m)
		}
	}
}

func TestDevUsersOnlyLocal(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	local, _ := oidc.ParseIssuer("http://localhost:8081")
	remote, _ := oidc.ParseIssuer("https://id.example.com")
	if _, err := devUsers(local, "testuser:Test@1234", log); err != nil {
		t.Fatal(err)
	}
	if _, err := devUsers(remote, "testuser:Test@1234", log); err == nil {
		t.Fatal("DEV_USERS accepted on a public issuer")
	}
	if _, err := devUsers(remote, "", log); err != nil {
		t.Fatal(err)
	}
}

func TestSessionSettings(t *testing.T) {
	ctx, log := context.Background(), slog.New(slog.DiscardHandler)
	if _, err := newProvider(ctx, log, env(map[string]string{"SESSION_IDLE": "15m", "SESSION_MAX": "8h"})); err != nil {
		t.Fatal(err)
	}
	for _, m := range []map[string]string{{"SESSION_IDLE": "soon"}, {"SESSION_IDLE": "11h"}, {"SESSION_MAX": "-1h"}} {
		if _, err := newProvider(ctx, log, env(m)); err == nil {
			t.Errorf("%v accepted", m)
		}
	}
}

// The demo setup: ENGINE=memory without OIDC_ISSUER runs on the own core.
func TestSetupOwnCore(t *testing.T) {
	ctx := context.Background()
	op, err := newProvider(ctx, slog.New(slog.DiscardHandler), env(map[string]string{"DEV_USERS": "testuser:Test@1234"}))
	if err != nil {
		t.Fatal(err)
	}
	e, auth, _, err := setup(env(nil), op)
	if err != nil {
		t.Fatal(err)
	}
	start, err := e.StartLogin(ctx, identity.LoginRequest{RedirectURI: "http://localhost:5173/", State: "state-0123456789abcdef", Nonce: "nonce-0123456789abcdef",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256", Scope: "openid profile email"})
	if err != nil || !strings.HasPrefix(start.AuthorizationURL, "http://localhost:8081/oauth2/authorize?") || !strings.Contains(start.AuthorizationURL, "client_id=iam-web-app") {
		t.Fatalf("login start %v %v", start, err)
	}
	users := op.Users().(interface{ All() []oidc.User }).All()
	if len(users) != 1 {
		t.Fatalf("users %v", users)
	}
	roles, err := e.UserRoles(ctx, users[0].Sub)
	if err != nil || len(roles) != 1 || roles[0] != "app-user" {
		t.Fatalf("testuser roles %v %v", roles, err)
	}
	if _, err := auth.Subject(ctx, "not-a-token"); identity.CodeOf(err) != identity.CodeUnauthenticated {
		t.Errorf("bad token: %v", err)
	}
}
