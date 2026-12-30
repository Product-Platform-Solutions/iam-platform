package oidc

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// RFC 6749 2.3.1 example: "Authorization: Basic czZCaGRSa3F0Mzo3RmpmcDBaQnIxS3REUmJuZlZkbUl3".
func TestParseBasicRFC6749Example(t *testing.T) {
	id, secret, err := parseBasic("Basic czZCaGRSa3F0Mzo3RmpmcDBaQnIxS3REUmJuZlZkbUl3")
	if err != nil || id != "s6BhdRkqt3" || secret != "7Fjfp0ZBr1KtDRbnfVdmIw" {
		t.Fatalf("%q %q %v", id, secret, err)
	}
	// Both parts are form-urlencoded first (2.3.1), so ':' and '%' survive.
	raw := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("a:b") + ":" + url.QueryEscape("p%:w+")))
	if id, secret, err = parseBasic("basic " + raw); err != nil || id != "a:b" || secret != "p%:w+" {
		t.Fatalf("%q %q %v", id, secret, err)
	}
	for _, h := range []string{"Bearer x", "Basic", "Basic !!!", "Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")), "Basic " + base64.StdEncoding.EncodeToString([]byte(":secret")), "Basic " + base64.StdEncoding.EncodeToString([]byte("a:%zz"))} {
		if _, _, err := parseBasic(h); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
}

func basicFor(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
}

// confidentialCode signs in through client id and returns its code.
func (b *browser) confidentialCode(id, redirectURI string) string {
	v := goodAuthParams()
	v.Set("client_id", id)
	v.Set("redirect_uri", redirectURI)
	res, page := b.authorize(v)
	if isLoginForm(res, page) {
		res, _ = b.submit(page, "testuser", "Test@1234")
	}
	u, _ := url.Parse(res.Header.Get("Location"))
	return u.Query().Get("code")
}

func (b *browser) tokenWith(form url.Values, authz string) (*http.Response, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathToken), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	_, body := decode(rec)
	return rec.Result(), body
}

// Story #141: both methods work with the right secret and fail with
// invalid_client otherwise.
func TestConfidentialClientAuth(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	const basicURI = "https://app.example.com/cb?tenant=a"
	form := func(code, redirect string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {testVerifier}}
	}
	// client_secret_basic, correct.
	res, body := b.tokenWith(form(b.confidentialCode("server-app", basicURI), basicURI), basicFor("server-app", testSecret))
	if res.StatusCode != http.StatusOK || body["id_token"] == nil {
		t.Fatalf("basic: %d %v", res.StatusCode, body)
	}
	// client_secret_post, correct.
	f := form(b.confidentialCode("post-app", "http://localhost:5173/"), "http://localhost:5173/")
	f.Set("client_id", "post-app")
	f.Set("client_secret", testSecret)
	if res, body = b.tokenWith(f, ""); res.StatusCode != http.StatusOK {
		t.Fatalf("post: %d %v", res.StatusCode, body)
	}

	cases := []struct {
		name   string
		client string
		mod    func(url.Values) string // returns Authorization
		code   string
		status int
	}{
		{"basic wrong secret", "server-app", func(url.Values) string { return basicFor("server-app", "wrong") }, "invalid_client", 401},
		{"basic secret prefix", "server-app", func(url.Values) string { return basicFor("server-app", testSecret[:len(testSecret)-1]) }, "invalid_client", 401},
		{"basic no secret", "server-app", func(url.Values) string { return basicFor("server-app", "") }, "invalid_client", 401},
		{"no authentication", "server-app", func(v url.Values) string { v.Set("client_id", "server-app"); return "" }, "invalid_client", 401},
		{"registered basic, used post", "server-app", func(v url.Values) string {
			v.Set("client_id", "server-app")
			v.Set("client_secret", testSecret)
			return ""
		}, "invalid_client", 401},
		{"registered post, used basic", "post-app", func(url.Values) string { return basicFor("post-app", testSecret) }, "invalid_client", 401},
		{"post wrong secret", "post-app", func(v url.Values) string { v.Set("client_id", "post-app"); v.Set("client_secret", "wrong"); return "" }, "invalid_client", 401},
		{"two methods", "server-app", func(v url.Values) string {
			v.Set("client_secret", testSecret)
			return basicFor("server-app", testSecret)
		}, "invalid_request", 400},
		{"basic and other client_id", "server-app", func(v url.Values) string { v.Set("client_id", "post-app"); return basicFor("server-app", testSecret) }, "invalid_client", 401},
		{"public client posing with Basic", "server-app", func(url.Values) string { return basicFor("iam-web-app", "") }, "invalid_client", 401},
	}
	for _, c := range cases {
		redirect := basicURI
		if c.client == "post-app" {
			redirect = "http://localhost:5173/"
		}
		v := form(b.confidentialCode(c.client, redirect), redirect)
		authz := c.mod(v)
		res, body := b.tokenWith(v, authz)
		wantTokenError(t, c.name, res, body, c.code, c.status)
	}
}

func TestSecretsStoredHashed(t *testing.T) {
	c, _ := testClients(t).Client(t.Context(), "server-app")
	if strings.Contains(string(c.SecretHash), testSecret) || len(c.SecretHash) != 32 || !c.secretMatches(testSecret) {
		t.Fatal("secret is not stored as a hash")
	}
	for name, bad := range map[string]Client{
		"confidential without secret": {ID: "x", Type: Confidential, AuthMethod: AuthSecretBasic, RedirectURIs: []string{"https://a.example/"}},
		"public with secret":          {ID: "x", Type: Public, SecretHash: HashSecret("s"), RedirectURIs: []string{"https://a.example/"}},
		"unknown method":              {ID: "x", Type: Confidential, AuthMethod: "private_key_jwt", SecretHash: HashSecret("s"), RedirectURIs: []string{"https://a.example/"}},
	} {
		if _, err := NewClientRegistry(bad); err == nil {
			t.Errorf("%s registered", name)
		}
	}
	if len(NewClientSecret()) < MinSecretLen {
		t.Error("generated secret too short")
	}
}

// parseBasic never panics and round-trips what a client would send.
func FuzzParseBasic(f *testing.F) {
	f.Add("s6BhdRkqt3", "7Fjfp0ZBr1KtDRbnfVdmIw")
	f.Add("a:b", "p%:w+")
	f.Fuzz(func(t *testing.T, id, secret string) {
		gotID, gotSecret, err := parseBasic(basicFor(id, secret))
		if id == "" {
			if err == nil {
				t.Fatal("empty ID accepted")
			}
			return
		}
		if err != nil || gotID != id || gotSecret != secret {
			t.Fatalf("(%q,%q) -> (%q,%q,%v)", id, secret, gotID, gotSecret, err)
		}
		_, _, _ = parseBasic("Basic " + id + secret)
	})
}
