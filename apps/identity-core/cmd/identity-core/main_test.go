package main

import (
	"context"
	"log/slog"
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
	e, auth, checks, err := setup(env(nil))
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
	}))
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
		if _, _, _, err := setup(env(m)); err == nil {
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
