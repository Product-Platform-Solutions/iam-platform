package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func (b *browser) logout(method string, v url.Values) (*http.Response, string) {
	target := b.p.cfg.Issuer.URL(PathEndSessn)
	var req *http.Request
	if method == http.MethodPost {
		req = withCT(httptest.NewRequest(method, target, strings.NewReader(v.Encode())), "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target+"?"+v.Encode(), nil)
	}
	return b.do(req)
}

func (b *browser) signedIn() bool {
	v := goodAuthParams()
	v.Set("prompt", "none")
	res, _ := b.authorize(v)
	u, _ := url.Parse(res.Header.Get("Location"))
	return u.Query().Get("code") != ""
}

// Story #165 criterion 1: RP-initiated logout ends the session and its
// refresh (and access) tokens stop working.
func TestLogoutEndsSessionAndTokens(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	body := b.tokens()
	res, _ := b.logout(http.MethodGet, url.Values{
		"id_token_hint": {body["id_token"].(string)}, "post_logout_redirect_uri": {"http://localhost:5173/"}, "state": {"bye-1"},
	})
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "http://localhost:5173/?state=bye-1" {
		t.Fatalf("logout: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if c := cookieAttrs(res, "ic_session"); c == nil || c.MaxAge >= 0 {
		t.Error("session cookie not cleared")
	}
	if b.signedIn() {
		t.Fatal("still signed in")
	}
	r, rb := b.tokenCall(refreshForm(body["refresh_token"].(string)))
	wantTokenError(t, "refresh after logout", r, rb, "invalid_grant", 400)
	if rec, _ := b.userinfoCall(http.MethodGet, "Bearer "+body["access_token"].(string)); rec.Code != http.StatusUnauthorized {
		t.Error("access token works after logout")
	}
	// An expired hint is still a valid hint; without a redirect a page says so.
	b2 := newBrowser(t, "http://localhost:8081")
	idt := b2.tokens()["id_token"].(string)
	b2.now = b2.now.Add(IDTokenTTL * 2)
	b2.signIn(goodAuthParams()) // keep the session alive
	res, page := b2.logout(http.MethodPost, url.Values{"id_token_hint": {idt}})
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "signed out") || b2.signedIn() {
		t.Fatalf("expired hint: %d %s", res.StatusCode, page)
	}
}

// Story #165 criterion 2 and sub-task #167: no redirect to an
// unregistered post_logout_redirect_uri, and no sign-out either.
func TestLogoutRedirectMustBeRegistered(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	idt := b.tokens()["id_token"].(string)
	for name, v := range map[string]url.Values{
		"unregistered":             {"id_token_hint": {idt}, "post_logout_redirect_uri": {"https://evil.example.invalid/"}},
		"near miss":                {"id_token_hint": {idt}, "post_logout_redirect_uri": {"http://localhost:5173"}},
		"other client's URI":       {"id_token_hint": {idt}, "client_id": {"account-console"}, "post_logout_redirect_uri": {"http://localhost:5175/account/"}},
		"no client identified":     {"post_logout_redirect_uri": {"http://localhost:5173/"}},
		"redirect not post-logout": {"client_id": {"account-console"}, "post_logout_redirect_uri": {"http://localhost:5175/account/"}},
	} {
		res, _ := b.logout(http.MethodGet, v)
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d %q", name, res.StatusCode, res.Header.Get("Location"))
		}
		if !b.signedIn() {
			t.Fatalf("%s: signed out by a refused request", name)
		}
	}
}

// Without proof that the request comes from the session's own RP, the user
// must confirm: a cross-site link alone does not sign them out.
func TestLogoutNeedsConfirmationWithoutHint(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	b.signIn(goodAuthParams())
	res, page := b.logout(http.MethodGet, url.Values{"client_id": {"iam-web-app"}, "post_logout_redirect_uri": {"http://localhost:5173/"}, "state": {"s"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(page, `name="confirm"`) || !b.signedIn() {
		t.Fatalf("no confirmation asked: %d", res.StatusCode)
	}
	confirm := regexp.MustCompile(`name="confirm" value="([^"]+)"`).FindStringSubmatch(page)[1]
	// A forged or reused confirmation does nothing.
	if res, _ = b.logout(http.MethodPost, url.Values{"confirm": {"forged"}}); !b.signedIn() {
		t.Fatal("forged confirmation signed out")
	}
	other := newBrowser(t, "http://localhost:8081")
	other.p, other.mux = b.p, b.mux
	other.signIn(goodAuthParams())
	other.logout(http.MethodPost, url.Values{"confirm": {confirm}})
	if !other.signedIn() {
		t.Fatal("a confirmation from another session signed this one out")
	}
	// The real confirmation was used up by that attempt, so ask again.
	_, page = b.logout(http.MethodGet, url.Values{"client_id": {"iam-web-app"}, "post_logout_redirect_uri": {"http://localhost:5173/"}, "state": {"s"}})
	confirm = regexp.MustCompile(`name="confirm" value="([^"]+)"`).FindStringSubmatch(page)[1]
	res, _ = b.logout(http.MethodPost, url.Values{"confirm": {confirm}, "client_id": {"iam-web-app"}, "post_logout_redirect_uri": {"http://localhost:5173/"}, "state": {"s"}})
	if res.Header.Get("Location") != "http://localhost:5173/?state=s" || b.signedIn() {
		t.Fatalf("confirmed logout: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !other.signedIn() {
		t.Fatal("logout of one browser ended another session")
	}
	// A hint for another session also needs confirmation.
	b3 := newBrowser(t, "http://localhost:8081")
	b3.p, b3.mux = b.p, b.mux
	b3.signIn(goodAuthParams())
	foreign := other.tokens()["id_token"].(string)
	if res, page := b3.logout(http.MethodGet, url.Values{"id_token_hint": {foreign}}); !strings.Contains(page, `name="confirm"`) || !b3.signedIn() {
		t.Fatalf("hint for another session: %d", res.StatusCode)
	}
}

func TestLogoutRejectsBadHints(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	body := b.tokens()
	idt := body["id_token"].(string)
	parts := strings.Split(idt, ".")
	flip := []byte(parts[1])
	flip[4] ^= 1
	for name, v := range map[string]url.Values{
		"tampered":        {"id_token_hint": {parts[0] + "." + string(flip) + "." + parts[2]}},
		"access token":    {"id_token_hint": {body["access_token"].(string)}},
		"garbage":         {"id_token_hint": {"x.y.z"}},
		"client mismatch": {"id_token_hint": {idt}, "client_id": {"account-console"}},
		"repeated param":  {"id_token_hint": {idt, idt}},
		"bad state":       {"id_token_hint": {idt}, "state": {"a\nb"}},
	} {
		res, _ := b.logout(http.MethodGet, v)
		if res.StatusCode != http.StatusBadRequest || !b.signedIn() {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
}

// Whatever the request, the endpoint redirects only to a registered
// post-logout URI.
func FuzzEndSession(f *testing.F) {
	f.Add("post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A5173%2F&client_id=iam-web-app&state=x")
	f.Add("post_logout_redirect_uri=https%3A%2F%2Fevil%2F&client_id=iam-web-app")
	f.Add("id_token_hint=a.b.c")
	b := &browser{cookies: map[string]string{}}
	iss, _ := ParseIssuer("http://localhost:8081")
	b.p, _ = New(Config{Issuer: iss, Keys: testKeys(f), Clients: testClients(f), Users: testUsers(f)})
	b.mux = http.NewServeMux()
	b.p.Routes(func(pat string, h http.Handler) { b.mux.Handle(pat, h) })
	f.Fuzz(func(t *testing.T, query string) {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8081"+PathEndSessn, nil)
		req.URL.RawQuery = query
		rec := httptest.NewRecorder()
		b.mux.ServeHTTP(rec, req)
		if loc := rec.Header().Get("Location"); loc != "" {
			u, err := url.Parse(loc)
			if err != nil || (u.Scheme+"://"+u.Host+u.Path != "http://localhost:5173/" && u.Scheme+"://"+u.Host+u.Path != "http://localhost:5174/") {
				t.Fatalf("redirected to %q", loc)
			}
		}
	})
}
