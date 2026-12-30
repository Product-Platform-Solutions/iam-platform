package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/identity/memory"
)

const origin = "http://localhost:5173"

// tokenMap is a fake Authenticator: token -> subject.
type tokenMap map[string]string

func (m tokenMap) Subject(_ context.Context, tok string) (string, error) {
	if sub, ok := m[tok]; ok {
		return sub, nil
	}
	return "", identity.Errorf(identity.CodeUnauthenticated, "the access token is not valid")
}

// RFC 7636 Appendix B.
const rfc7636Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

func newAPI(t testing.TB) (*Server, *memory.Engine, identity.User) {
	t.Helper()
	e := memory.New(memory.Config{
		AuthorizationEndpoint: "http://localhost:8080/realms/iam-platform/protocol/openid-connect/auth",
		ClientID:              "iam-web-app",
		Roles:                 []string{"admin", "user"},
	})
	u, err := e.CreateUser(context.Background(), identity.NewUser{Username: "alice", Email: "alice@example.com", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AssignRole(context.Background(), u.ID, "user"); err != nil {
		t.Fatal(err)
	}
	s := New(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", nil)
	s.MountAPI(APIConfig{Engine: e, Auth: tokenMap{"alice-token": u.ID, "bob-token": "bob-id"}, AllowedOrigins: []string{origin + "/"}})
	return s, e, u
}

func do(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) identity.Code {
	t.Helper()
	var e identity.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("error body %q: %v", rec.Body, err)
	}
	return e.Code
}

var jsonCT = map[string]string{"Content-Type": "application/json", "Origin": origin}

func loginBody(mut func(m map[string]any)) string {
	m := map[string]any{
		"redirectUri":         origin + "/",
		"state":               "af0ifjsldkj-0S6_WzA2Mj",
		"nonce":               "n-0S6_WzA2Mj",
		"codeChallenge":       rfc7636Challenge,
		"codeChallengeMethod": "S256",
		"scope":               "openid profile email",
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestStartLogin(t *testing.T) {
	s, _, _ := newAPI(t)
	rec := do(s, http.MethodPost, "/v1/login/start", loginBody(nil), jsonCT)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Errorf("Access-Control-Allow-Origin = %q", got)
	}
	var out identity.LoginStart
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(out.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{
		"response_type": "code", "client_id": "iam-web-app", "redirect_uri": origin + "/",
		"state": "af0ifjsldkj-0S6_WzA2Mj", "nonce": "n-0S6_WzA2Mj", "code_challenge": rfc7636Challenge,
		"code_challenge_method": "S256", "scope": "openid profile email",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
}

func TestStartLoginRejects(t *testing.T) {
	s, _, _ := newAPI(t)
	cases := []struct {
		name string
		body string
		hdr  map[string]string
	}{
		{"plain PKCE (RFC 9700 2.1.1)", loginBody(func(m map[string]any) { m["codeChallengeMethod"] = "plain" }), jsonCT},
		{"no challenge", loginBody(func(m map[string]any) { delete(m, "codeChallenge") }), jsonCT},
		{"no state", loginBody(func(m map[string]any) { delete(m, "state") }), jsonCT},
		{"unknown field", loginBody(func(m map[string]any) { m["clientSecret"] = "x" }), jsonCT},
		{"not JSON", "redirectUri=x", jsonCT},
		{"trailing data", loginBody(nil) + "{}", jsonCT},
		{"wrong content type", loginBody(nil), map[string]string{"Content-Type": "text/plain"}},
		{"body too large", `{"state":"` + strings.Repeat("a", maxBody) + `"}`, jsonCT},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := do(s, http.MethodPost, "/v1/login/start", c.body, c.hdr)
			if rec.Code != http.StatusBadRequest || errCode(t, rec) != identity.CodeInvalidArgument {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
		})
	}
	if rec := do(s, http.MethodGet, "/v1/login/start", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/login/start = %d, want 405", rec.Code)
	}
}

func TestUserRoles(t *testing.T) {
	s, _, u := newAPI(t)
	path := "/v1/users/" + u.ID + "/roles"
	rec := do(s, http.MethodGet, path, "", map[string]string{"Authorization": "Bearer alice-token", "Origin": origin})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"roles":["user"]`) {
		t.Errorf("body %s", rec.Body)
	}
	// RFC 9110 11.1: the scheme name is case-insensitive.
	if rec := do(s, http.MethodGet, path, "", map[string]string{"Authorization": "bEaReR alice-token"}); rec.Code != http.StatusOK {
		t.Errorf("lower-case scheme = %d", rec.Code)
	}
}

func TestUserRolesRejects(t *testing.T) {
	s, _, u := newAPI(t)
	path := "/v1/users/" + u.ID + "/roles"
	cases := []struct {
		name, auth, path string
		status           int
		challenge        string
	}{
		// RFC 6750 3.1: no credentials -> 401 with a bare Bearer challenge, no error code.
		{"no token", "", path, 401, `Bearer realm="identity-core"`},
		{"basic scheme", "Basic YWxpY2U6c2VjcmV0", path, 401, `Bearer realm="identity-core"`},
		// RFC 6750 3.1: invalid_token for a bad or unknown token.
		{"malformed token", "Bearer a b", path, 401, `Bearer realm="identity-core", error="invalid_token"`},
		{"unknown token", "Bearer nope", path, 401, `Bearer realm="identity-core", error="invalid_token"`},
		{"other user's roles", "Bearer bob-token", path, 403, ""},
		{"missing user, own id", "Bearer bob-token", "/v1/users/bob-id/roles", 404, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hdr := map[string]string{}
			if c.auth != "" {
				hdr["Authorization"] = c.auth
			}
			rec := do(s, http.MethodGet, c.path, "", hdr)
			if rec.Code != c.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, c.status, rec.Body)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != c.challenge {
				t.Errorf("WWW-Authenticate = %q, want %q", got, c.challenge)
			}
		})
	}
}

func TestAdminRoutesNotServed(t *testing.T) {
	s, _, u := newAPI(t)
	for _, r := range []struct{ method, path string }{
		{http.MethodPost, "/v1/users"},
		{http.MethodGet, "/v1/users/" + u.ID},
		{http.MethodPost, "/v1/users/" + u.ID + "/roles"},
		{http.MethodGet, "/v1/audit-events"},
	} {
		rec := do(s, r.method, r.path, `{"username":"mallory","email":"m@example.com"}`, map[string]string{"Authorization": "Bearer alice-token", "Content-Type": "application/json"})
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want it not served", r.method, r.path, rec.Code)
		}
	}
}

func TestCORS(t *testing.T) {
	s, _, _ := newAPI(t)
	pre := map[string]string{"Origin": origin, "Access-Control-Request-Method": "POST"}
	rec := do(s, http.MethodOptions, "/v1/login/start", "", pre)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != origin ||
		!strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight %d %v", rec.Code, rec.Header())
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("credentials must not be allowed")
	}
	evil := map[string]string{"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"}
	if rec := do(s, http.MethodOptions, "/v1/login/start", "", evil); rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight from other origin %d %v", rec.Code, rec.Header())
	}
	evil["Content-Type"] = "application/json"
	if rec := do(s, http.MethodPost, "/v1/login/start", loginBody(nil), evil); rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("other origin got an Allow-Origin header")
	}
}

func TestInternalErrorsAreHidden(t *testing.T) {
	s := New(slog.New(slog.NewTextHandler(io.Discard, nil)), "test", nil)
	// No authorization endpoint configured: the engine fails internally.
	s.MountAPI(APIConfig{Engine: memory.New(memory.Config{}), Auth: tokenMap{}})
	rec := do(s, http.MethodPost, "/v1/login/start", loginBody(nil), jsonCT)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"message":"internal error"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// RFC 6750 2.1 b64token vectors.
func TestBearerToken(t *testing.T) {
	good := map[string]string{
		"Bearer mF_9.B5f-4.1JqM":    "mF_9.B5f-4.1JqM", // RFC 6750 2.1 example
		"Bearer abc+/~==":           "abc+/~==",
		"bearer x":                  "x",
		"Bearer  spaced":            "spaced",
		"Bearer eyJ.eyJ.sig-_~+/==": "eyJ.eyJ.sig-_~+/==",
	}
	for in, want := range good {
		got, err := BearerToken(in)
		if err != nil || got != want {
			t.Errorf("BearerToken(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "Bearer", "Bearer ", "Bearer ==", "Bearer a=b", "Bearer a b", "Bearer a\tb", "Bearer é", "Token abc", "Bearerabc"} {
		if _, err := BearerToken(in); identity.CodeOf(err) != identity.CodeUnauthenticated {
			t.Errorf("BearerToken(%q) err = %v, want unauthenticated", in, err)
		}
	}
}

func FuzzBearerToken(f *testing.F) {
	for _, s := range []string{"Bearer mF_9.B5f-4.1JqM", "Bearer ", "bearer a==", "Basic x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		tok, err := BearerToken(h)
		if err != nil {
			return
		}
		if tok == "" || strings.ContainsAny(tok, " \t\r\n\"\\,") || !isB64Token(tok) {
			t.Fatalf("accepted bad token %q from %q", tok, h)
		}
	})
}

// The login handler must answer every body with 200 or a 4xx error body,
// never a 5xx or a panic, and never echo an unvalidated redirect.
func FuzzStartLoginHandler(f *testing.F) {
	s, _, _ := newAPI(f)
	f.Add(loginBody(nil))
	f.Add(loginBody(func(m map[string]any) { m["redirectUri"] = "javascript:alert(1)" }))
	f.Add(`{"state":1}`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, body string) {
		rec := do(s, http.MethodPost, "/v1/login/start", body, jsonCT)
		switch {
		case rec.Code == http.StatusOK:
			var out identity.LoginStart
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(out.AuthorizationURL)
			if err != nil || u.Host != "localhost:8080" {
				t.Fatalf("authorization URL %q", out.AuthorizationURL)
			}
			r, err := url.Parse(u.Query().Get("redirect_uri"))
			if err != nil || (r.Scheme != "https" && r.Scheme != "http") {
				t.Fatalf("redirect_uri %q let through", u.Query().Get("redirect_uri"))
			}
		case rec.Code >= 400 && rec.Code < 500:
			if !bytes.Contains(rec.Body.Bytes(), []byte(`"code":"invalid_argument"`)) {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
		default:
			t.Fatalf("status %d for %q", rec.Code, body)
		}
	})
}
