package keycloak

import (
	"os"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/identitytest"
)

// TestContractAgainstRealKeycloak runs the identity contract against a real
// Keycloak with the iam-platform realm imported. It is skipped unless
// KEYCLOAK_URL is set, e.g.:
//
//	docker compose -f infra/docker/docker-compose.local.yml up -d keycloak
//	KEYCLOAK_URL=http://localhost:8080 go test ./identity/keycloak -run Real -v
func TestContractAgainstRealKeycloak(t *testing.T) {
	base := os.Getenv("KEYCLOAK_URL")
	if base == "" {
		t.Skip("KEYCLOAK_URL not set")
	}
	secret := os.Getenv("KEYCLOAK_ADMIN_CLIENT_SECRET")
	if secret == "" {
		secret = "local-dev-only-identity-core-secret"
	}
	e, err := New(Config{BaseURL: base, Realm: "iam-platform", AdminClientID: "identity-core-admin", AdminClientSecret: secret, LoginClientID: "iam-web-app"})
	if err != nil {
		t.Fatal(err)
	}
	identitytest.Run(t, e, identitytest.Options{ExistingRoles: [2]string{"app-user", "app-admin"}, ClientID: "iam-web-app", AuditDelay: 10 * time.Second})
}
