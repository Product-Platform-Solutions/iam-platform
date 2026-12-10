package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
)

// fakeOP is a minimal OpenID provider: discovery and UserInfo.
func fakeOP(t *testing.T, userinfo http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var discoveries atomic.Int32
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("GET /realms/r/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		discoveries.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + srv.URL + `/realms/r","userinfo_endpoint":"` + srv.URL + `/realms/r/userinfo"}`))
	})
	mux.HandleFunc("GET /realms/r/userinfo", userinfo)
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &discoveries
}

func TestUserInfoAuth(t *testing.T) {
	srv, discoveries := fakeOP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer good" {
			// RFC 6750 3.1
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"sub":"248289761001","name":"Jane Doe"}`)) // OIDC Core 5.3.2 example
	})
	a := &UserInfoAuth{Issuer: srv.URL + "/realms/r/"}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		sub, err := a.Subject(ctx, "good")
		if err != nil || sub != "248289761001" {
			t.Fatalf("Subject = %q, %v", sub, err)
		}
	}
	if n := discoveries.Load(); n != 1 {
		t.Errorf("discovery fetched %d times, want once", n)
	}
	if _, err := a.Subject(ctx, "bad"); identity.CodeOf(err) != identity.CodeUnauthenticated {
		t.Errorf("bad token: %v", err)
	}
}

func TestUserInfoAuthProviderFaults(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"500": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"no sub": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"x"}`))
		},
		"signed JWT response": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/jwt")
			_, _ = w.Write([]byte(`eyJ.eyJ.sig`))
		},
		"not JSON": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`<html>`))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := fakeOP(t, h)
			a := &UserInfoAuth{Issuer: srv.URL + "/realms/r"}
			// A provider fault is "can't tell" (503), never a 401 and never a subject.
			if sub, err := a.Subject(context.Background(), "good"); identity.CodeOf(err) != identity.CodeUnavailable || sub != "" {
				t.Fatalf("Subject = %q, %v", sub, err)
			}
		})
	}
}

func TestUserInfoAuthDiscoveryFailureIsRetried(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/openid-configuration" && fail.Load():
			w.WriteHeader(404)
		case r.URL.Path == "/.well-known/openid-configuration":
			_, _ = w.Write([]byte(`{"userinfo_endpoint":"` + srv.URL + `/ui"}`))
		case r.URL.Path == "/ui":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"u1"}`))
		}
	}))
	defer srv.Close()
	a := &UserInfoAuth{Issuer: srv.URL}
	if _, err := a.Subject(context.Background(), "t"); identity.CodeOf(err) != identity.CodeUnavailable {
		t.Fatalf("first call: %v", err)
	}
	fail.Store(false)
	if sub, err := a.Subject(context.Background(), "t"); err != nil || sub != "u1" {
		t.Fatalf("after recovery: %q, %v", sub, err)
	}
}

func TestUserInfoAuthRejectsBadEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"userinfo_endpoint":"file:///etc/passwd"}`))
	}))
	defer srv.Close()
	if _, err := (&UserInfoAuth{Issuer: srv.URL}).Subject(context.Background(), "t"); identity.CodeOf(err) != identity.CodeUnavailable {
		t.Fatalf("err = %v", err)
	}
}
