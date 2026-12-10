package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testSecret = "s3cr3t-for-tests-only-0123456789abcdef"

func testClients(t testing.TB) *ClientRegistry {
	t.Helper()
	r, err := NewClientRegistry(append(DevClients(),
		Client{
			ID: "server-app", Type: Confidential, SecretHash: HashSecret(testSecret),
			RedirectURIs: []string{"https://app.example.com/cb?tenant=a"},
		},
		Client{
			ID: "post-app", Type: Confidential, AuthMethod: AuthSecretPost, SecretHash: HashSecret(testSecret),
			RedirectURIs: []string{"http://localhost:5173/"},
		},
	)...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// RFC 9700 4.1.3: redirect URIs are compared as exact strings. Each of these
// differs from the registered "http://localhost:5173/" in a way a lenient
// (normalizing, prefix or wildcard) matcher would accept.
func TestRedirectURIExactMatch(t *testing.T) {
	c, _ := testClients(t).Client(t.Context(), "iam-web-app")
	if !c.RedirectAllowed("http://localhost:5173/") || !c.RedirectAllowed("http://localhost:5174/") {
		t.Fatal("registered URIs rejected")
	}
	for _, u := range []string{
		"http://localhost:5173",                       // missing slash (RFC 3986 6.2.3 would equate)
		"HTTP://localhost:5173/",                      // scheme case (6.2.2.1)
		"http://LOCALHOST:5173/",                      // host case
		"http://localhost:5173/.",                     // dot segment (6.2.2.3)
		"http://localhost:5173/%7E",                   // percent-encoding
		"http://localhost:5173/?",                     // empty query
		"http://localhost:5173/#",                     // empty fragment
		"http://localhost:5173/callback",              // path suffix (prefix match)
		"http://localhost:5173/?next=https://evil",    // added query
		"http://localhost:5173.evil.example.invalid/", // A02 look-alike host
		"http://localhost:9615/",                      // A03 other port
		"https://localhost:5173/",                     // other scheme
		"http://127.0.0.1:5173/",                      // same machine, other host string
		"http://localhost:5173/ ",                     // trailing space
		"https://evil.example.invalid/callback",       // A01
		"",
	} {
		if c.RedirectAllowed(u) {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestClientValidation(t *testing.T) {
	good := Client{ID: "a", Type: Public, RedirectURIs: []string{"https://a.example/cb"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Client){
		"empty ID":          func(c *Client) { c.ID = "" },
		"space in ID":       func(c *Client) { c.ID = "a b" },
		"bad type":          func(c *Client) { c.Type = "trusted" },
		"no redirect":       func(c *Client) { c.RedirectURIs = nil },
		"relative":          func(c *Client) { c.RedirectURIs = []string{"/cb"} },
		"fragment":          func(c *Client) { c.RedirectURIs = []string{"https://a.example/cb#x"} },
		"wildcard":          func(c *Client) { c.RedirectURIs = []string{"https://a.example/*"} },
		"http not loopback": func(c *Client) { c.RedirectURIs = []string{"http://a.example/cb"} },
		"credentials":       func(c *Client) { c.RedirectURIs = []string{"https://u:p@a.example/cb"} },
		"javascript":        func(c *Client) { c.RedirectURIs = []string{"javascript:alert(1)"} },
		"bad logout URI":    func(c *Client) { c.PostLogoutRedirectURIs = []string{"http://evil.example/"} },
	} {
		c := good
		c.RedirectURIs = append([]string(nil), good.RedirectURIs...)
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := NewClientRegistry(good, good); err == nil {
		t.Error("duplicate client ID accepted")
	}
}

func authorizeReq(t *testing.T, mux http.Handler, method string, v url.Values) *httptest.ResponseRecorder {
	t.Helper()
	target := "http://localhost:8081" + PathAuthorize
	var req *http.Request
	if method == http.MethodPost {
		req = httptest.NewRequest(method, target, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target+"?"+v.Encode(), nil)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// Story #123 acceptance criteria at the endpoint: unregistered clients and
// inexact redirect URIs get an error page, never a redirect.
func TestAuthorizeRejectsUnregistered(t *testing.T) {
	_, mux := newTestProvider(t, "http://localhost:8081")
	base := url.Values{"client_id": {"iam-web-app"}, "redirect_uri": {"http://localhost:5173/"}, "response_type": {"code"}, "state": {"s"}}
	for name, mod := range map[string]func(url.Values){
		"unknown client":        func(v url.Values) { v.Set("client_id", "no-such-client") },
		"no client":             func(v url.Values) { v.Del("client_id") },
		"two client_ids":        func(v url.Values) { v.Add("client_id", "account-console") },
		"no redirect_uri":       func(v url.Values) { v.Del("redirect_uri") },
		"unregistered redirect": func(v url.Values) { v.Set("redirect_uri", "https://evil.example.invalid/callback") },
		"look-alike host":       func(v url.Values) { v.Set("redirect_uri", "http://localhost:5173.evil.example.invalid/") },
		"other port":            func(v url.Values) { v.Set("redirect_uri", "http://localhost:9615/") },
		"other client's URI":    func(v url.Values) { v.Set("redirect_uri", "http://localhost:5175/account/") },
		"two redirect_uris":     func(v url.Values) { v.Add("redirect_uri", "http://localhost:5174/") },
		"script in client_id":   func(v url.Values) { v.Set("client_id", "<script>alert(1)</script>") },
	} {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			v := url.Values{}
			for k, vals := range base {
				v[k] = append([]string(nil), vals...)
			}
			mod(v)
			rec := authorizeReq(t, mux, m, v)
			if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
				t.Errorf("%s %s: status %d location %q", m, name, rec.Code, rec.Header().Get("Location"))
			}
			if strings.Contains(rec.Body.String(), "<script>") {
				t.Errorf("%s: input reflected unescaped", name)
			}
			if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: page headers missing", name)
			}
		}
	}
}

// A valid client and exact redirect URI may be redirected to, carrying state
// and iss (RFC 9207), and any query the registered URI already has.
func TestAuthorizeRedirectsOnlyToRegistered(t *testing.T) {
	_, mux := newTestProvider(t, "http://localhost:8081")
	rec := authorizeReq(t, mux, http.MethodGet, url.Values{"client_id": {"server-app"}, "redirect_uri": {"https://app.example.com/cb?tenant=a"}, "state": {"xyz"}})
	loc, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || err != nil {
		t.Fatalf("status %d", rec.Code)
	}
	q := loc.Query()
	if loc.Scheme+"://"+loc.Host+loc.Path != "https://app.example.com/cb" || q.Get("tenant") != "a" || q.Get("state") != "xyz" || q.Get("iss") != "http://localhost:8081" || q.Get("error") == "" || q.Get("code") != "" {
		t.Errorf("location %s", loc)
	}
}

// Only a byte-exact registered URI is ever accepted.
func FuzzRedirectAllowed(f *testing.F) {
	c := Client{ID: "c", Type: Public, RedirectURIs: []string{"http://localhost:5173/", "https://app.example.com/cb?x=1"}}
	for _, s := range []string{"http://localhost:5173/", "http://localhost:5173", "HTTP://localhost:5173/", "https://app.example.com/cb?x=1&y=2", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if c.RedirectAllowed(s) && s != c.RedirectURIs[0] && s != c.RedirectURIs[1] {
			t.Fatalf("%q accepted", s)
		}
		if ValidateRedirectURI(s) == nil {
			u, err := url.Parse(s)
			if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(s, "#") || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
				t.Fatalf("registrable but unsafe: %q", s)
			}
		}
	})
}
