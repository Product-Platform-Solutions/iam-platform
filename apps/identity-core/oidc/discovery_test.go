package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/keys"
)

// testKeys is one RS256 key shared by the package's tests (generating RSA
// keys is slow).
var sharedKeys *keys.Manager

func testKeys(t testing.TB) *keys.Manager {
	t.Helper()
	if sharedKeys == nil {
		s, err := keys.NewSealer(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		m, err := keys.NewManager(keys.Options{Store: keys.NewMemory(), Sealer: s})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Ensure(context.Background()); err != nil {
			t.Fatal(err)
		}
		sharedKeys = m
	}
	return sharedKeys
}

func newTestProvider(t *testing.T, issuer string) (*Provider, *http.ServeMux) {
	t.Helper()
	iss, err := ParseIssuer(issuer)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{Issuer: iss, Keys: testKeys(t), Clients: testClients(t), Users: testUsers(t)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	p.Routes(func(pat string, h http.Handler) { mux.Handle(pat, h) })
	return p, mux
}

func getJSON(t *testing.T, h http.Handler, target string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	var m map[string]any
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("%s: body is not JSON: %v", target, err)
		}
	}
	return rec, m
}

// The same checks as tests/oidc-contract/test/01-discovery.test.js (D01-D09),
// run without a network.
func TestDiscoveryDocument(t *testing.T) {
	for _, issuer := range []string{"http://localhost:8081", "https://idp.example.com/realms/iam-platform"} {
		t.Run(issuer, func(t *testing.T) {
			p, mux := newTestProvider(t, issuer)
			iss := p.cfg.Issuer
			rec, d := getJSON(t, mux, iss.OpenIDConfigurationURL())
			// D01
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("D01: status %d, content type %q", rec.Code, rec.Header().Get("Content-Type"))
			}
			// D02
			if d["issuer"] != issuer {
				t.Errorf("D02: issuer %v", d["issuer"])
			}
			// D03, D04
			for _, k := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "end_session_endpoint"} {
				s, _ := d[k].(string)
				u, err := url.Parse(s)
				if err != nil || !u.IsAbs() || u.Fragment != "" || u.Host != iss.u.Host {
					t.Errorf("D04: %s = %q", k, s)
				}
			}
			has := func(k, v string) bool {
				arr, _ := d[k].([]any)
				return slices.Contains(arr, any(v))
			}
			for _, c := range [][2]string{
				{"response_types_supported", "code"},
				{"subject_types_supported", "public"},
				{"id_token_signing_alg_values_supported", "RS256"}, // D03, OIDC Core 15.1
				{"scopes_supported", "openid"},                     // D05
				{"grant_types_supported", "authorization_code"},    // D06
				{"grant_types_supported", "refresh_token"},         // D06
				{"code_challenge_methods_supported", "S256"},       // D07
			} {
				if !has(c[0], c[1]) {
					t.Errorf("%s does not include %s", c[0], c[1])
				}
			}
			for _, c := range [][2]string{
				{"id_token_signing_alg_values_supported", "none"},
				{"code_challenge_methods_supported", "plain"},
				{"response_types_supported", "token"},
				{"grant_types_supported", "password"},
				{"grant_types_supported", "implicit"},
			} {
				if has(c[0], c[1]) {
					t.Errorf("%s must not include %s", c[0], c[1])
				}
			}
			// D08
			if d["authorization_response_iss_parameter_supported"] != true {
				t.Error("D08: authorization_response_iss_parameter_supported is not true")
			}
			if d["request_uri_parameter_supported"] != false {
				t.Error("request_uri_parameter_supported must be false explicitly (its default is true)")
			}
			// D09: both RFC 8414 locations, same issuer
			for _, u := range []string{iss.URL("/.well-known/oauth-authorization-server"), iss.AuthorizationServerMetadataURL()} {
				rec, m := getJSON(t, mux, u)
				if rec.Code != http.StatusOK || m["issuer"] != issuer {
					t.Errorf("D09: %s -> %d, issuer %v", u, rec.Code, m["issuer"])
				}
			}
		})
	}
}

func TestDiscoveryNegative(t *testing.T) {
	_, mux := newTestProvider(t, "https://idp.example.com/t1")
	for _, c := range []struct{ method, target string }{
		{http.MethodPost, "https://idp.example.com/t1/.well-known/openid-configuration"},
		{http.MethodGet, "https://idp.example.com/.well-known/openid-configuration"},    // wrong place for a path issuer
		{http.MethodGet, "https://idp.example.com/t2/.well-known/openid-configuration"}, // another tenant
		{http.MethodGet, "https://idp.example.com/t1/.well-known/openid-configuration/x"},
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(c.method, c.target, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("%s %s answered 200", c.method, c.target)
		}
	}
}

func TestDiscoveryHeaders(t *testing.T) {
	_, mux := newTestProvider(t, "http://localhost:8081")
	rec, _ := getJSON(t, mux, "/.well-known/openid-configuration")
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("CORS %q", got)
	}
	head := httptest.NewRecorder()
	mux.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/.well-known/openid-configuration", nil))
	if head.Code != http.StatusOK {
		t.Errorf("HEAD -> %d", head.Code)
	}
}
