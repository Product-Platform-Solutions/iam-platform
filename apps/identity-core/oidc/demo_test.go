package oidc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A single-page app on an allowed origin can redeem its code; other
// origins get no CORS grant and their preflight is refused.
func TestTokenEndpointCORS(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	b.p.cfg.CORSOrigins = []string{"http://localhost:5173"}
	b.mux = http.NewServeMux()
	b.p.Routes(func(pat string, h http.Handler) { b.mux.Handle(pat, h) })

	pre := func(origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodOptions, b.p.cfg.Issuer.URL(PathToken), nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		b.mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := pre("http://localhost:5173"); rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("allowed preflight: %d %v", rec.Code, rec.Header())
	}
	if rec := pre("https://evil.example"); rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign preflight: %d %v", rec.Code, rec.Header())
	}

	code := b.signIn(goodAuthParams())
	req := withCT(httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken), strings.NewReader(exchangeForm(code).Encode())), "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost:5173")
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("exchange from the app: %d %v", rec.Code, rec.Header())
	}
	// Errors carry the header too, so the app can read them.
	req = withCT(httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken), strings.NewReader("grant_type=x&client_id=iam-web-app")), "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("foreign origin granted CORS")
	}
}

// The ID token carries the profile and email claims its scopes grant.
func TestIDTokenProfileClaims(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	v := goodAuthParams()
	v.Set("scope", "openid profile email")
	_, body := b.tokenCall(exchangeForm(b.signIn(v)))
	c := b.verify(body["id_token"].(string), "JWT")
	if c["preferred_username"] != "testuser" || c["email"] != "testuser@iamplatform.dev" || c["name"] != "Test User" || c["email_verified"] != true {
		t.Fatalf("claims %v", c)
	}
	_, body = b.tokenCall(exchangeForm(b.signIn(goodAuthParams()))) // openid profile
	if c := b.verify(body["id_token"].(string), "JWT"); c["email"] != nil || c["preferred_username"] != "testuser" {
		t.Fatalf("email without the email scope: %v", c)
	}
}
