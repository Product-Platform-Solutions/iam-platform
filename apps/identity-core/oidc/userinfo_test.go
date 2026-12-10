package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func (b *browser) userinfoCall(method, authz string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(method, b.p.cfg.Issuer.URL(PathUserInfo), nil)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec, m
}

// RFC 6750 2.1 example credentials "Bearer mF_9.B5f-4.1JqM".
func TestBearerTokenParsing(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer mF_9.B5f-4.1JqM")
	if tok, ok := bearerToken(r); !ok || tok != "mF_9.B5f-4.1JqM" {
		t.Fatalf("%q %v", tok, ok)
	}
	r.Header.Set("Authorization", "bearer mF_9.B5f-4.1JqM") // scheme is case-insensitive
	if tok, ok := bearerToken(r); !ok || tok != "mF_9.B5f-4.1JqM" {
		t.Fatal("lower-case scheme")
	}
	for _, h := range []string{"Basic abc", "Bearer", "Bearer ", "Bearer a b", "Bearer\tx"} {
		r.Header.Set("Authorization", h)
		if tok, ok := bearerToken(r); ok && tok != "" {
			t.Errorf("%q accepted", h)
		}
	}
	r.Header.Del("Authorization")
	if tok, ok := bearerToken(r); !ok || tok != "" {
		t.Error("absent header is not 'no token'")
	}
	r.Header.Add("Authorization", "Bearer a")
	r.Header.Add("Authorization", "Bearer b")
	if _, ok := bearerToken(r); ok {
		t.Error("two Authorization headers accepted")
	}
}

// Story #153 and contract U01-U04.
func TestUserInfo(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	v := goodAuthParams()
	v.Set("scope", "openid profile email")
	_, body := b.tokenCall(exchangeForm(b.signIn(v)))
	at := body["access_token"].(string)
	idSub := b.verify(body["id_token"].(string), "JWT")["sub"]

	for _, m := range []string{http.MethodGet, http.MethodPost} {
		rec, claims := b.userinfoCall(m, "Bearer "+at)
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("U03 %s: %d", m, rec.Code)
		}
		want := map[string]any{"sub": idSub, "name": "Test User", "given_name": "Test", "family_name": "User", "preferred_username": "testuser", "email": "testuser@iamplatform.dev", "email_verified": true}
		for k, v := range want {
			if claims[k] != v {
				t.Errorf("claim %s = %v, want %v", k, claims[k], v)
			}
		}
		if len(claims) != len(want) {
			t.Errorf("extra claims: %v", claims)
		}
	}

	// U01: no token -> 401 with a bare Bearer challenge.
	rec, _ := b.userinfoCall(http.MethodGet, "")
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Bearer realm="http://localhost:8081"` {
		t.Errorf("U01: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	parts := strings.Split(at, ".")
	flip := []byte(parts[1])
	flip[5] ^= 1
	for name, tok := range map[string]string{
		"U02 made-up":        "not-a-token",
		"U04 tampered":       parts[0] + "." + string(flip) + "." + parts[2],
		"ID token as access": body["id_token"].(string),
		"refresh token":      body["refresh_token"].(string),
		"signature stripped": parts[0] + "." + parts[1] + ".",
	} {
		rec, m := b.userinfoCall(http.MethodGet, "Bearer "+tok)
		if rec.Code != http.StatusUnauthorized || m["error"] != "invalid_token" || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) || m["sub"] != nil {
			t.Errorf("%s: %d %v %q", name, rec.Code, m, rec.Header().Get("WWW-Authenticate"))
		}
	}
	if rec, _ := b.userinfoCall(http.MethodGet, "Basic abc"); rec.Code != http.StatusBadRequest {
		t.Errorf("Basic credentials: %d", rec.Code)
	}

	// Expired.
	b.now = b.now.Add(AccessTokenTTL)
	if rec, _ := b.userinfoCall(http.MethodGet, "Bearer "+at); rec.Code != http.StatusUnauthorized {
		t.Error("expired access token accepted")
	}
}

// Sub-task #155: only the claims the scopes allow.
func TestScopeClaims(t *testing.T) {
	u, _ := testUsers(t).Authenticate(t.Context(), "testuser", "Test@1234")
	if got := ScopeClaims(u, []string{"openid"}); len(got) != 1 || got["sub"] != u.Sub {
		t.Errorf("openid only: %v", got)
	}
	if got := ScopeClaims(u, []string{"openid", "email"}); len(got) != 3 || got["email"] == nil || got["name"] != nil {
		t.Errorf("openid email: %v", got)
	}
	if got := ScopeClaims(u, []string{"openid", "profile"}); got["email"] != nil || got["preferred_username"] != "testuser" {
		t.Errorf("openid profile: %v", got)
	}
	bare := User{Sub: "s", Username: "x"}
	if got := ScopeClaims(bare, []string{"openid", "profile", "email"}); len(got) != 2 {
		t.Errorf("empty values must be left out: %v", got)
	}
}

// A revoked grant (code replay or refresh reuse) stops its access tokens.
func TestUserInfoRevokedGrant(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	_, body := b.tokenCall(exchangeForm(b.signIn(goodAuthParams())))
	at, rt := body["access_token"].(string), body["refresh_token"].(string)
	if rec, _ := b.userinfoCall(http.MethodGet, "Bearer "+at); rec.Code != http.StatusOK {
		t.Fatal("fresh token refused")
	}
	b.tokenCall(refreshForm(rt))
	b.tokenCall(refreshForm(rt)) // reuse -> family revoked
	if rec, _ := b.userinfoCall(http.MethodGet, "Bearer "+at); rec.Code != http.StatusUnauthorized {
		t.Fatal("access token of a revoked family still works")
	}
}

func TestUserInfoCORS(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	req := httptest.NewRequest(http.MethodOptions, b.p.cfg.Issuer.URL(PathUserInfo), nil)
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Headers") != "Authorization" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("preflight %d %v", rec.Code, rec.Header())
	}
}

// Whatever the Authorization header, UserInfo never returns claims without
// a token the provider issued.
func FuzzUserInfo(f *testing.F) {
	f.Add("Bearer mF_9.B5f-4.1JqM")
	f.Add("Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.")
	f.Add("")
	iss, _ := ParseIssuer("http://localhost:8081")
	p, _ := New(Config{Issuer: iss, Keys: testKeys(f), Clients: testClients(f), Users: testUsers(f), Now: func() time.Time { return time.Unix(1_800_000_000, 0) }})
	mux := http.NewServeMux()
	p.Routes(func(pat string, h http.Handler) { mux.Handle(pat, h) })
	f.Fuzz(func(t *testing.T, authz string) {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8081"+PathUserInfo, nil)
		if authz != "" {
			req.Header["Authorization"] = []string{authz}
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), `"sub"`) || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%q -> %d %s", authz, rec.Code, rec.Body.String())
		}
	})
}
