package memory_test

import (
	"context"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/identitytest"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
)

func TestContract(t *testing.T) {
	e := memory.New(memory.Config{AuthorizationEndpoint: "http://localhost:9000/authorize", ClientID: "iam-web-app", Roles: []string{"app-user", "app-admin"}})
	identitytest.Run(t, e, identitytest.Options{ExistingRoles: [2]string{"app-user", "app-admin"}, ClientID: "iam-web-app"})
}

func TestSeed(t *testing.T) {
	e := memory.New(memory.Config{Roles: []string{"app-user"}})
	ctx := context.Background()
	if err := e.Seed(identity.User{ID: "sub-1", Username: "u1"}, "app-user"); err != nil {
		t.Fatal(err)
	}
	if roles, err := e.UserRoles(ctx, "sub-1"); err != nil || len(roles) != 1 || roles[0] != "app-user" {
		t.Fatalf("%v %v", roles, err)
	}
	for name, err := range map[string]error{
		"duplicate":    e.Seed(identity.User{ID: "sub-1", Username: "u1"}),
		"unknown role": e.Seed(identity.User{ID: "sub-2", Username: "u2"}, "root"),
		"no ID":        e.Seed(identity.User{Username: "u3"}),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
