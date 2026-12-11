package oidc

import (
	"crypto"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
)

func (b *browser) tokenCall(form url.Values) (*http.Response, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Result(), m
}

// signIn runs the browser flow and returns the code.
func (b *browser) signIn(v url.Values) string {
	b.t.Helper()
	res, page := b.authorize(v)
	if isLoginForm(res, page) {
		res, _ = b.submit(page, "testuser", "Test@1234")
	}
	return location(b.t, res).Get("code")
}

func exchangeForm(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://localhost:5173/"}, "code_verifier": {testVerifier}, "client_id": {"iam-web-app"}}
}

func (b *browser) verify(tok string, typ string) map[string]any {
	b.t.Helper()
	set, err := PublicKeySet(b.p.cfg.Keys)
	if err != nil {
		b.t.Fatal(err)
	}
	h, payload, err := jose.Verify(tok, []jose.Alg{jose.RS256}, func(h jose.Header) (crypto.PublicKey, error) {
		for _, k := range set.Keys {
			if k.Kid == h.Kid {
				return k.PublicKey()
			}
		}
		return nil, jose.ErrInvalid
	})
	if err != nil || h.Typ != typ || h.Kid == "" {
		b.t.Fatalf("token does not verify against the JWKS: %v %+v", err, h)
	}
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		b.t.Fatal(err)
	}
	return c
}

func wantTokenError(t *testing.T, name string, res *http.Response, body map[string]any, code string, status int) {
	t.Helper()
	if res.StatusCode != status || body["error"] != code || body["access_token"] != nil ||
		res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/json" {
		t.Errorf("%s: %d %v (want %d %s)", name, res.StatusCode, body, status, code)
	}
	if d, ok := body["error_description"]; ok {
		if _, isStr := d.(string); !isStr {
			t.Errorf("%s: error_description is not a string", name)
		}
	}
}

// Story #136 criterion 1 and contract L03-L06, L14.
func TestCodeExchange(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	code := b.signIn(goodAuthParams())
	res, body := b.tokenCall(exchangeForm(code))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("exchange: %d %v", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Pragma") != "no-cache" {
		t.Error("L14: token response is cacheable")
	}
	if body["token_type"] != "Bearer" || body["expires_in"] != float64(600) || body["scope"] != "openid profile" {
		t.Errorf("L03: %v", body)
	}
	user, _ := testUsers(t).User(t.Context(), mustSub(t))
	at := b.verify(body["access_token"].(string), "at+jwt")
	if at["sub"] != user.Sub || at["client_id"] != "iam-web-app" || at["iss"] != "http://localhost:8081" || at["gid"] == "" {
		t.Errorf("access token %v", at)
	}
	idt := b.verify(body["id_token"].(string), "JWT")
	now := float64(b.now.Unix())
	if idt["iss"] != "http://localhost:8081" || idt["sub"] != user.Sub || idt["aud"] != "iam-web-app" || idt["nonce"] != "n-1" ||
		idt["iat"] != now || idt["exp"] != now+600 {
		t.Errorf("ID token %v", idt)
	}
}

func mustSub(t *testing.T) string {
	u, _ := testUsers(t).Authenticate(t.Context(), "testuser", "Test@1234")
	return u.Sub
}

// Story #136 criterion 2 and contract L09-L13: every bad exchange is
// invalid_grant (or invalid_request when something is missing), and the
// code is gone after one attempt.
func TestCodeExchangeRejects(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	cases := []struct {
		name   string
		mod    func(url.Values)
		code   string
		status int
	}{
		{"L10 other redirect_uri", func(v url.Values) { v.Set("redirect_uri", "http://localhost:5173/other-path") }, "invalid_grant", 400},
		{"registered but different redirect_uri", func(v url.Values) { v.Set("redirect_uri", "http://localhost:5174/") }, "invalid_grant", 400},
		{"L11 other client", func(v url.Values) { v.Set("client_id", "account-console") }, "invalid_grant", 400},
		{"L12 wrong verifier", func(v url.Values) { v.Set("code_verifier", strings.Repeat("x", 64)) }, "invalid_grant", 400},
		{"L13 no verifier", func(v url.Values) { v.Del("code_verifier") }, "invalid_request", 400},
		{"no redirect_uri", func(v url.Values) { v.Del("redirect_uri") }, "invalid_request", 400},
		{"N05 no code", func(v url.Values) { v.Del("code") }, "invalid_request", 400},
		{"N06 unknown client", func(v url.Values) { v.Set("client_id", "no-such-client") }, "invalid_client", 401},
		{"N07 no client", func(v url.Values) { v.Del("client_id") }, "invalid_client", 401},
		{"N12 public client with a secret", func(v url.Values) { v.Set("client_secret", "wrong-secret") }, "invalid_client", 401},
		{"repeated code", func(v url.Values) { v.Add("code", "x") }, "invalid_request", 400},
	}
	for _, c := range cases {
		code := b.signIn(goodAuthParams())
		form := exchangeForm(code)
		c.mod(form)
		res, body := b.tokenCall(form)
		wantTokenError(t, c.name, res, body, c.code, c.status)
		if c.code == "invalid_grant" {
			// The failed attempt used the code up.
			res, body = b.tokenCall(exchangeForm(code))
			wantTokenError(t, c.name+" then retry", res, body, "invalid_grant", 400)
		}
	}
	// Expired.
	code := b.signIn(goodAuthParams())
	b.now = b.now.Add(CodeTTL + time.Second)
	res, body := b.tokenCall(exchangeForm(code))
	wantTokenError(t, "expired code", res, body, "invalid_grant", 400)
}

// L09: a replayed code is refused, and the grant it started is revoked.
func TestCodeReplayRevokesGrant(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	code := b.signIn(goodAuthParams())
	res, body := b.tokenCall(exchangeForm(code))
	if res.StatusCode != http.StatusOK {
		t.Fatal(body)
	}
	gid := b.verify(body["access_token"].(string), "at+jwt")["gid"].(string)
	if b.p.store.GrantRevoked(gid) {
		t.Fatal("revoked before replay")
	}
	res, body = b.tokenCall(exchangeForm(code))
	wantTokenError(t, "replay", res, body, "invalid_grant", 400)
	if !b.p.store.GrantRevoked(gid) {
		t.Fatal("replay did not revoke the grant")
	}
}

// Contract N01-N04, N08-N11 and transport rules.
func TestTokenEndpointRejects(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	pub := url.Values{"client_id": {"iam-web-app"}}
	with := func(kv ...string) url.Values {
		v := url.Values{}
		for k, vals := range pub {
			v[k] = vals
		}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	for name, c := range map[string]struct {
		form   url.Values
		code   string
		status int
	}{
		"N01 made-up code":       {with("grant_type", "authorization_code", "code", newSecret(), "redirect_uri", "http://localhost:5173/", "code_verifier", testVerifier), "invalid_grant", 400},
		"N03 unknown grant_type": {with("grant_type", "urn:example:bogus"), "unsupported_grant_type", 400},
		"N04 no grant_type":      {with("code", "x"), "invalid_request", 400},
		"N08 password grant":     {with("grant_type", "password", "username", "testuser", "password", "Test@1234"), "unsupported_grant_type", 400},
		"implicit":               {with("grant_type", "implicit"), "unsupported_grant_type", 400},
		"client_credentials":     {with("grant_type", "client_credentials"), "unsupported_grant_type", 400},
		"N10 made-up refresh":    {with("grant_type", "refresh_token", "refresh_token", newSecret()), "invalid_grant", 400},
		"N11 no refresh_token":   {with("grant_type", "refresh_token"), "invalid_request", 400},
	} {
		res, body := b.tokenCall(c.form)
		wantTokenError(t, name, res, body, c.code, c.status)
	}
	// N02 and transport: GET, JSON body, query parameters, Basic auth for
	// a public client.
	for name, req := range map[string]*http.Request{
		"N02 GET":          httptest.NewRequest(http.MethodGet, b.p.cfg.Issuer.URL(PathToken), nil),
		"JSON body":        withCT(httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken), strings.NewReader(`{"grant_type":"authorization_code"}`)), "application/json"),
		"query parameters": withCT(httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken)+"?code=x", strings.NewReader("grant_type=authorization_code&client_id=iam-web-app")), "application/x-www-form-urlencoded"),
	} {
		rec := httptest.NewRecorder()
		b.mux.ServeHTTP(rec, req)
		if rec.Code < 400 || rec.Code >= 500 || strings.Contains(rec.Body.String(), "access_token") {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	req := withCT(httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken), strings.NewReader("grant_type=authorization_code&code=x")), "application/x-www-form-urlencoded")
	req.SetBasicAuth("iam-web-app", "x")
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Errorf("Basic auth on a public client: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func withCT(r *http.Request, ct string) *http.Request { r.Header.Set("Content-Type", ct); return r }

// Whatever is posted, the endpoint answers JSON with no-store, and never
// issues tokens without a code it issued.
func FuzzTokenEndpoint(f *testing.F) {
	f.Add("grant_type=authorization_code&code=x&client_id=iam-web-app&redirect_uri=http%3A%2F%2Flocalhost%3A5173%2F&code_verifier=" + testVerifier)
	f.Add("grant_type=refresh_token&refresh_token=x&client_id=iam-web-app")
	f.Add("grant_type=password&username=testuser&password=Test%401234&client_id=iam-web-app")
	f.Add("%zz")
	iss, _ := ParseIssuer("http://localhost:8081")
	p, err := New(Config{Issuer: iss, Keys: testKeys(f), Clients: testClients(f), Users: testUsers(f)})
	if err != nil {
		f.Fatal(err)
	}
	mux := http.NewServeMux()
	p.Routes(func(pat string, h http.Handler) { mux.Handle(pat, h) })
	f.Fuzz(func(t *testing.T, body string) {
		req := withCT(httptest.NewRequest(http.MethodPost, "http://localhost:8081"+PathToken, strings.NewReader(body)), "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%q -> %d %v", body, rec.Code, rec.Header())
		}
		var m map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &m) != nil || m["error"] == nil || m["access_token"] != nil {
			t.Fatalf("%q -> %s", body, rec.Body.String())
		}
	})
}

func decode(rec *httptest.ResponseRecorder) (int, map[string]any) {
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}
