package main

import (
	"context"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/keycloak"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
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
