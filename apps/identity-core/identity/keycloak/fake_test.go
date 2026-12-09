package keycloak

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// fakeKeycloak mimics the slice of Keycloak's admin REST API the adapter
// uses, including its quirks (Location header, default-roles composite,
// admin events). Integration tests against a real Keycloak are in
// integration_test.go.
type fakeKeycloak struct {
	mu     sync.Mutex
	users  map[string]kcUser
	maps   map[string][]kcRole
	admin  []kcAdminEvent
	roles  map[string]kcRole
	nextID int
	tokens int
}

func newFake() *fakeKeycloak {
	return &fakeKeycloak{users: map[string]kcUser{}, maps: map[string][]kcRole{}, roles: map[string]kcRole{
		"app-user": {ID: "r1", Name: "app-user"}, "app-admin": {ID: "r2", Name: "app-admin"},
		"default-roles-iam-platform": {ID: "r0", Name: "default-roles-iam-platform"}}}
}

func (f *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	if p == "/realms/iam-platform/protocol/openid-connect/token" {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "identity-core-admin" || secret != "s3cret" || r.FormValue("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthorized_client"}`)
			return
		}
		f.tokens++
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rest, ok := strings.CutPrefix(p, "/admin/realms/iam-platform/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	now := time.Now().UnixMilli()
	switch {
	case r.Method == "POST" && rest == "users":
		var u kcUser
		json.NewDecoder(r.Body).Decode(&u)
		for _, x := range f.users {
			if x.Username == u.Username || x.Email == u.Email {
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"errorMessage":"User exists with same username"}`)
				return
			}
		}
		f.nextID++
		u.ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", f.nextID)
		u.CreatedTimestamp = now
		f.users[u.ID] = u
		f.maps[u.ID] = []kcRole{f.roles["default-roles-iam-platform"]}
		f.admin = append(f.admin, kcAdminEvent{Time: now, OperationType: "CREATE", ResourceType: "USER", ResourcePath: "users/" + u.ID})
		w.Header().Set("Location", "http://kc/admin/realms/iam-platform/users/"+u.ID)
		w.WriteHeader(http.StatusCreated)
	case r.Method == "GET" && len(parts) == 2 && parts[0] == "users":
		u, ok := f.users[parts[1]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"User not found"}`)
			return
		}
		json.NewEncoder(w).Encode(u)
	case r.Method == "GET" && len(parts) == 2 && parts[0] == "roles":
		role, ok := f.roles[parts[1]]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"Could not find role"}`)
			return
		}
		json.NewEncoder(w).Encode(role)
	case len(parts) == 4 && parts[0] == "users" && parts[2] == "role-mappings" && parts[3] == "realm":
		id := parts[1]
		if _, ok := f.users[id]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(f.maps[id])
			return
		}
		var add []kcRole
		json.NewDecoder(r.Body).Decode(&add)
		for _, a := range add {
			has := false
			for _, m := range f.maps[id] {
				has = has || m.Name == a.Name
			}
			if !has {
				f.maps[id] = append(f.maps[id], a)
			}
		}
		f.admin = append(f.admin, kcAdminEvent{Time: now, OperationType: "CREATE", ResourceType: "REALM_ROLE_MAPPING", ResourcePath: "users/" + id + "/role-mappings/realm"})
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "GET" && rest == "events":
		json.NewEncoder(w).Encode([]kcEvent{{Time: now - 1000, Type: "LOGIN", UserID: "someone", IPAddress: "127.0.0.1"}, {Time: now - 2000, Type: "CODE_TO_TOKEN", UserID: "someone"}})
	case r.Method == "GET" && rest == "admin-events":
		out := make([]kcAdminEvent, len(f.admin))
		for i := range f.admin { // Keycloak returns newest first
			out[i] = f.admin[len(f.admin)-1-i]
		}
		json.NewEncoder(w).Encode(out)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
