package memory_test

import (
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/identitytest"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
)

func TestContract(t *testing.T) {
	e := memory.New(memory.Config{AuthorizationEndpoint: "http://localhost:9000/authorize", ClientID: "iam-web-app", Roles: []string{"app-user", "app-admin"}})
	identitytest.Run(t, e, identitytest.Options{ExistingRoles: [2]string{"app-user", "app-admin"}, ClientID: "iam-web-app"})
}
