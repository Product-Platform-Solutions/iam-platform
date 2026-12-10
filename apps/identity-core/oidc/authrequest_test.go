package oidc

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/pkce"
)

const testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // RFC 7636 B

func goodAuthParams() url.Values {
	return url.Values{
		"client_id": {"iam-web-app"}, "redirect_uri": {"http://localhost:5173/"},
		"response_type": {"code"}, "scope": {"openid profile"}, "state": {"st-1"}, "nonce": {"n-1"},
		"code_challenge": {pkce.Challenge(testVerifier)}, "code_challenge_method": {"S256"},
	}
}

func redirectQuery(t *testing.T, rec interface{ Header() http.Header }) url.Values {
	t.Helper()
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || loc.Host != "localhost:5173" {
		t.Fatalf("not redirected to the client: %q", rec.Header().Get("Location"))
	}
	return loc.Query()
}

func TestParseAuthRequestAccepts(t *testing.T) {
	c, _ := testClients(t).Client(t.Context(), "iam-web-app")
	q := goodAuthParams()
	q.Set("prompt", "login consent")
	q.Set("max_age", "0")
	req, aerr := parseAuthRequest(c, "http://localhost:5173/", q)
	if aerr != nil {
		t.Fatal(aerr)
	}
	if req.State != "st-1" || req.Nonce != "n-1" || req.MaxAge != 0 || len(req.Scopes) != 2 || req.CodeChallenge != pkce.Challenge(testVerifier) {
		t.Errorf("%+v", req)
	}
}

// Story #127 acceptance criteria and contract tests A05-A10, A12: each
// request is refused with the OAuth/OIDC error code, by redirect, with
// state and iss, and never with a code.
func TestAuthorizeValidation(t *testing.T) {
	_, mux := newTestProvider(t, "http://localhost:8081")
	cases := []struct {
		name string
		mod  func(url.Values)
		want string
	}{
		{"A05 no code_challenge", func(v url.Values) { v.Del("code_challenge"); v.Del("code_challenge_method") }, "invalid_request"},
		{"A06 plain", func(v url.Values) { v.Set("code_challenge", testVerifier); v.Set("code_challenge_method", "plain") }, "invalid_request"},
		{"method missing (= plain)", func(v url.Values) { v.Del("code_challenge_method") }, "invalid_request"},
		{"A07 S999", func(v url.Values) { v.Set("code_challenge_method", "S999") }, "invalid_request"},
		{"malformed challenge", func(v url.Values) { v.Set("code_challenge", "short") }, "invalid_request"},
		{"A08 bogus response_type", func(v url.Values) { v.Set("response_type", "bogus") }, "unsupported_response_type"},
		{"A12 token", func(v url.Values) { v.Set("response_type", "token") }, "unsupported_response_type"},
		{"A12 id_token token", func(v url.Values) { v.Set("response_type", "id_token token") }, "unsupported_response_type"},
		{"A12 id_token", func(v url.Values) { v.Set("response_type", "id_token") }, "unsupported_response_type"},
		{"no response_type", func(v url.Values) { v.Del("response_type") }, "invalid_request"},
		{"no openid", func(v url.Values) { v.Set("scope", "profile") }, "invalid_scope"},
		{"unknown scope", func(v url.Values) { v.Set("scope", "openid admin") }, "invalid_scope"},
		{"response_mode fragment", func(v url.Values) { v.Set("response_mode", "fragment") }, "invalid_request"},
		{"request object", func(v url.Values) { v.Set("request", "eyJ...") }, "request_not_supported"},
		{"request_uri", func(v url.Values) { v.Set("request_uri", "https://x") }, "request_uri_not_supported"},
		{"registration", func(v url.Values) { v.Set("registration", "{}") }, "registration_not_supported"},
		{"repeated scope", func(v url.Values) { v.Add("scope", "openid") }, "invalid_request"},
		{"control char in nonce", func(v url.Values) { v.Set("nonce", "a\nb") }, "invalid_request"},
		{"bad prompt", func(v url.Values) { v.Set("prompt", "bogus") }, "invalid_request"},
		{"prompt none+login", func(v url.Values) { v.Set("prompt", "none login") }, "invalid_request"},
		{"negative max_age", func(v url.Values) { v.Set("max_age", "-1") }, "invalid_request"},
		{"A09 prompt=none, no session", func(v url.Values) { v.Set("prompt", "none") }, "login_required"},
	}
	for _, c := range cases {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			v := goodAuthParams()
			c.mod(v)
			rec := authorizeReq(t, mux, m, v)
			if rec.Code != http.StatusFound {
				t.Errorf("%s %s: status %d", m, c.name, rec.Code)
				continue
			}
			q := redirectQuery(t, rec)
			if q.Get("error") != c.want || q.Get("code") != "" || q.Get("iss") != "http://localhost:8081" || q.Get("state") != "st-1" {
				t.Errorf("%s %s: %v", m, c.name, q)
			}
		}
	}
	// A malformed state is not echoed back.
	v := goodAuthParams()
	v.Set("state", "a\r\nSet-Cookie: x")
	if q := redirectQuery(t, authorizeReq(t, mux, http.MethodGet, v)); q.Has("state") || q.Get("error") != "invalid_request" {
		t.Errorf("bad state: %v", q)
	}
}

// Whatever the parameters, an accepted request has a code flow, openid,
// a valid S256 challenge and bounded free-text fields.
func FuzzParseAuthRequest(f *testing.F) {
	f.Add("code", "openid", pkce.Challenge(testVerifier), "S256", "s", "n", "", "")
	f.Add("token", "openid", testVerifier, "plain", "", "", "none", "5")
	c := Client{ID: "c", Type: Public, RedirectURIs: []string{"https://a.example/cb"}}
	f.Fuzz(func(t *testing.T, rt, scope, cc, ccm, state, nonce, prompt, maxAge string) {
		q := url.Values{"response_type": {rt}, "scope": {scope}, "code_challenge": {cc}, "code_challenge_method": {ccm}, "state": {state}, "nonce": {nonce}, "prompt": {prompt}, "max_age": {maxAge}}
		req, aerr := parseAuthRequest(c, "https://a.example/cb", q)
		if aerr != nil {
			if aerr.code == "" {
				t.Fatal("error without a code")
			}
			return
		}
		if rt != "code" || ccm != "S256" || !pkce.ValidChallenge(req.CodeChallenge) || len(req.State) > maxParamLen || len(req.Nonce) > maxParamLen {
			t.Fatalf("accepted %+v", req)
		}
		found := false
		for _, s := range req.Scopes {
			found = found || s == "openid"
		}
		if !found {
			t.Fatal("accepted without openid")
		}
	})
}
