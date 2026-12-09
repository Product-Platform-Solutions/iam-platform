package keycloak

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/identitytest"
)

func newTestEngine(t *testing.T, secret string) (*Engine, *fakeKeycloak) {
	f := newFake()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	e, err := New(Config{BaseURL: srv.URL, PublicURL: "http://localhost:8080", Realm: "iam-platform",
		AdminClientID: "identity-core-admin", AdminClientSecret: secret, LoginClientID: "iam-web-app"})
	if err != nil {
		t.Fatal(err)
	}
	return e, f
}

func TestContractAgainstFakeKeycloak(t *testing.T) {
	e, f := newTestEngine(t, "s3cret")
	identitytest.Run(t, e, identitytest.Options{ExistingRoles: [2]string{"app-user", "app-admin"}, ClientID: "iam-web-app"})
	if f.tokens != 1 {
		t.Errorf("fetched %d service-account tokens, want 1 (cached)", f.tokens)
	}
}

func TestLoginURLUsesPublicURL(t *testing.T) {
	e, _ := newTestEngine(t, "s3cret")
	ls, err := e.StartLogin(context.Background(), identity.LoginRequest{RedirectURI: "http://localhost:5173/", State: "0123456789abcdef",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: "S256"})
	if err != nil {
		t.Fatal(err)
	}
	const want = "http://localhost:8080/realms/iam-platform/protocol/openid-connect/auth?"
	if len(ls.AuthorizationURL) < len(want) || ls.AuthorizationURL[:len(want)] != want {
		t.Fatalf("url = %s", ls.AuthorizationURL)
	}
}

func TestWrongSecretIsUnavailable(t *testing.T) {
	e, _ := newTestEngine(t, "wrong")
	if err := e.Ping(context.Background()); identity.CodeOf(err) != identity.CodeUnavailable {
		t.Fatalf("got %v, want unavailable", err)
	}
	if _, err := e.GetUser(context.Background(), "x"); identity.CodeOf(err) != identity.CodeUnavailable {
		t.Fatalf("got %v, want unavailable", err)
	}
}

func TestLoginEventsAreMapped(t *testing.T) {
	e, _ := newTestEngine(t, "s3cret")
	evs, err := e.AuditEvents(context.Background(), identity.AuditQuery{Types: []identity.AuditEventType{identity.EventLogin}})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Type != identity.EventLogin || evs[0].IP != "127.0.0.1" {
		t.Fatalf("events = %+v (CODE_TO_TOKEN must be dropped)", evs)
	}
}

func TestMapAdminEvent(t *testing.T) {
	cases := []struct {
		ev   kcAdminEvent
		t    identity.AuditEventType
		user string
	}{
		{kcAdminEvent{OperationType: "CREATE", ResourceType: "USER", ResourcePath: "users/u1"}, identity.EventUserCreated, "u1"},
		{kcAdminEvent{OperationType: "CREATE", ResourceType: "REALM_ROLE_MAPPING", ResourcePath: "users/u1/role-mappings/realm"}, identity.EventRoleAssigned, "u1"},
		{kcAdminEvent{OperationType: "UPDATE", ResourceType: "USER", ResourcePath: "users/u1"}, "", ""},
		{kcAdminEvent{OperationType: "CREATE", ResourceType: "CLIENT", ResourcePath: "clients/c1"}, "", ""},
	}
	for _, c := range cases {
		if typ, u := mapAdminEvent(c.ev); typ != c.t || u != c.user {
			t.Errorf("%+v -> %q %q", c.ev, typ, u)
		}
	}
}
