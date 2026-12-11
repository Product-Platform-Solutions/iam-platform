package oidc

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/pkce"
)

var sharedUsers *DevUsers

// testUsers uses few PBKDF2 iterations: tests check behaviour, not cost.
func testUsers(t testing.TB) *DevUsers {
	t.Helper()
	if sharedUsers == nil {
		u, err := ParseDevUsers("testuser:Test@1234,alice:Alice-pass-1", 1000)
		if err != nil {
			t.Fatal(err)
		}
		sharedUsers = u
	}
	return sharedUsers
}

// RFC 7914 section 11: PBKDF2-HMAC-SHA256 ("passwd", "salt", c=1, dkLen=64),
// the KDF behind the dev users' password hashes.
func TestPBKDF2SHA256Vector(t *testing.T) {
	got, err := pbkdf2.Key(sha256.New, "passwd", []byte("salt"), 1, 64)
	if err != nil {
		t.Fatal(err)
	}
	const want = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if hex.EncodeToString(got) != want {
		t.Fatalf("got %x", got)
	}
}

// browser drives the provider like a user agent: it keeps cookies (by name,
// ignoring attributes, like the contract suite) and never follows redirects.
type browser struct {
	t       *testing.T
	p       *Provider
	mux     *http.ServeMux
	now     time.Time
	cookies map[string]string
	last    *http.Response
}

func newBrowser(t *testing.T, issuer string) *browser {
	t.Helper()
	b := &browser{t: t, now: time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC), cookies: map[string]string{}}
	iss, err := ParseIssuer(issuer)
	if err != nil {
		t.Fatal(err)
	}
	b.p, err = New(Config{Issuer: iss, Keys: testKeys(t), Clients: testClients(t), Users: testUsers(t), Now: func() time.Time { return b.now }})
	if err != nil {
		t.Fatal(err)
	}
	b.mux = http.NewServeMux()
	b.p.Routes(func(pat string, h http.Handler) { b.mux.Handle(pat, h) })
	return b
}

func (b *browser) do(req *http.Request) (*http.Response, string) {
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	res := rec.Result()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	body, _ := io.ReadAll(res.Body)
	b.last = res
	return res, string(body)
}

func (b *browser) authorize(v url.Values) (*http.Response, string) {
	return b.do(httptest.NewRequest(http.MethodGet, b.p.cfg.Issuer.URL(PathAuthorize)+"?"+v.Encode(), nil))
}

var handleRE = regexp.MustCompile(`name="login" value="([^"]+)"`)

func (b *browser) submit(page, user, pw string) (*http.Response, string) {
	b.t.Helper()
	m := handleRE.FindStringSubmatch(page)
	if m == nil {
		b.t.Fatalf("no login form in page: %.300s", page)
	}
	form := url.Values{"login": {m[1]}, "username": {user}, "password": {pw}}
	req := httptest.NewRequest(http.MethodPost, b.p.cfg.Issuer.URL(PathLogin), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

func isLoginForm(res *http.Response, body string) bool {
	return res.StatusCode == http.StatusOK && strings.Contains(body, `type="password"`) && handleRE.MatchString(body)
}

func location(t *testing.T, res *http.Response) url.Values {
	t.Helper()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want a redirect", res.StatusCode)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || u.Host != "localhost:5173" {
		t.Fatalf("redirected to %q", res.Header.Get("Location"))
	}
	return u.Query()
}

func cookieAttrs(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Story #131 acceptance criteria: valid credentials end in a redirect with
// a single-use code and the original state; the session cookie is HttpOnly,
// Secure and SameSite.
func TestSignInReturnsCode(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	res, page := b.authorize(goodAuthParams())
	if !isLoginForm(res, page) {
		t.Fatalf("no login form: %d", res.StatusCode)
	}
	if c := cookieAttrs(res, "ic_login"); c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("pending-login cookie %+v", c)
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("login page can be framed")
	}
	res, _ = b.submit(page, "testuser", "Test@1234")
	q := location(t, res)
	if q.Get("state") != "st-1" || q.Get("iss") != "http://localhost:8081" || q.Get("code") == "" || q.Has("error") {
		t.Fatalf("redirect %v", q)
	}
	sc := cookieAttrs(res, "ic_session")
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" || sc.Domain != "" {
		t.Fatalf("session cookie %+v", sc)
	}
	if _, ok := b.cookies["ic_login"]; ok {
		t.Error("pending-login cookie not cleared")
	}
	// The code is bound to client, redirect URI, PKCE challenge, nonce,
	// user and session, and can be taken once.
	user, _ := testUsers(t).Authenticate(t.Context(), "testuser", "Test@1234")
	code, ok := b.p.store.TakeCode(q.Get("code"), b.now)
	if !ok || code.ClientID != "iam-web-app" || code.RedirectURI != "http://localhost:5173/" || code.CodeChallenge != pkce.Challenge(testVerifier) ||
		code.Nonce != "n-1" || code.Sub != user.Sub || code.SessionID == "" || !code.AuthTime.Equal(b.now) {
		t.Fatalf("code record %+v", code)
	}
	if _, ok := b.p.store.TakeCode(q.Get("code"), b.now); ok {
		t.Fatal("code taken twice")
	}
}

func TestCodeExpires(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	_, page := b.authorize(goodAuthParams())
	res, _ := b.submit(page, "testuser", "Test@1234")
	code := location(t, res).Get("code")
	b.now = b.now.Add(CodeTTL)
	if _, ok := b.p.store.TakeCode(code, b.now); ok {
		t.Fatal("expired code accepted")
	}
}

// A11: wrong passwords show the form again and never give a code; an
// unknown user gets the same answer; too many attempts end the request.
func TestWrongPassword(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	_, page := b.authorize(goodAuthParams())
	res, page2 := b.submit(page, "testuser", "wrong")
	if !isLoginForm(res, page2) || !strings.Contains(page2, "wrong") {
		t.Fatal("wrong password did not show the form again")
	}
	_, page3 := b.submit(page2, "nobody", "wrong")
	if strings.ReplaceAll(page3, "nobody", "testuser") != page2 {
		t.Error("unknown user and wrong password are answered differently")
	}
	for i := 0; i < MaxLoginAttempts-2; i++ {
		res, page3 = b.submit(page3, "testuser", "wrong")
	}
	res, _ = b.submit(page3, "testuser", "Test@1234") // attempt 6
	if q := location(t, res); q.Get("error") != "access_denied" || q.Has("code") {
		t.Fatalf("after too many attempts: %v", q)
	}
}

func TestLoginNeedsTheSameBrowser(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	_, page := b.authorize(goodAuthParams())
	other := newBrowser(t, "http://localhost:8081")
	other.p, other.mux = b.p, b.mux // same provider, different cookie jar
	if res, _ := other.submit(page, "testuser", "Test@1234"); res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
		t.Fatalf("login completed from another browser: %d", res.StatusCode)
	}
	b.cookies["ic_login"] = newSecret()
	if res, _ := b.submit(page, "testuser", "Test@1234"); res.StatusCode != http.StatusBadRequest {
		t.Fatal("login completed with a different binding cookie")
	}
	b.now = b.now.Add(PendingLoginTTL + time.Second)
	if res, _ := b.submit(`name="login" value="nope"`, "testuser", "Test@1234"); res.StatusCode != http.StatusBadRequest {
		t.Fatal("unknown handle accepted")
	}
}

// Single sign-on, prompt and max_age (OIDC Core 3.1.2.1).
func TestSessionReuse(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	_, page := b.authorize(goodAuthParams())
	res, _ := b.submit(page, "testuser", "Test@1234")
	first := b.cookies["ic_session"]
	location(t, res)

	b.now = b.now.Add(time.Minute)
	if q := location(t, mustRes(b.authorize(goodAuthParams()))); q.Get("code") == "" {
		t.Fatal("signed-in browser was not given a code")
	}
	v := goodAuthParams()
	v.Set("prompt", "none")
	if q := location(t, mustRes(b.authorize(v))); q.Get("code") == "" || q.Get("state") != "st-1" {
		t.Fatalf("prompt=none with a session: %v", q)
	}
	v.Set("prompt", "login")
	if res, page := b.authorize(v); !isLoginForm(res, page) {
		t.Fatal("prompt=login did not ask again")
	}
	v.Del("prompt")
	v.Set("max_age", "30")
	res, page = b.authorize(v)
	if !isLoginForm(res, page) {
		t.Fatal("max_age exceeded but no new sign-in")
	}
	res, _ = b.submit(page, "testuser", "Test@1234")
	location(t, res)
	if b.cookies["ic_session"] == first {
		t.Fatal("session value reused after a new sign-in")
	}
	// A forged session cookie is not a session.
	nb := newBrowser(t, "http://localhost:8081")
	nb.p, nb.mux = b.p, b.mux
	nb.cookies["ic_session"] = newSecret()
	v = goodAuthParams()
	v.Set("prompt", "none")
	if q := location(t, mustRes(nb.authorize(v))); q.Get("error") != "login_required" {
		t.Fatalf("forged cookie: %v", q)
	}
}

func mustRes(res *http.Response, _ string) *http.Response { return res }

func TestHTTPSIssuerUsesHostPrefix(t *testing.T) {
	b := newBrowser(t, "https://id.example.com")
	res, _ := b.authorize(goodAuthParams())
	if cookieAttrs(res, "__Host-ic_login") == nil {
		t.Fatal("https issuer without __Host- cookie")
	}
}

func TestParseDevUsers(t *testing.T) {
	u, err := ParseDevUsers("testuser:Test@1234", 1000)
	if err != nil {
		t.Fatal(err)
	}
	tu, ok := u.Authenticate(t.Context(), "testuser", "Test@1234")
	if !ok || tu.Email != "testuser@iamplatform.dev" || !tu.EmailVerified || tu.GivenName != "Test" || len(tu.Sub) != 36 {
		t.Fatalf("%+v", tu)
	}
	again, _ := ParseDevUsers("testuser:other", 1000)
	if a, _ := again.User(t.Context(), tu.Sub); a.Sub != tu.Sub {
		t.Error("sub is not stable across restarts")
	}
	for _, bad := range []string{"nopassword", ":pw", "a b:pw", "u:", "u:a,u:b", "u:pw\x00", "u:p\nw"} {
		if _, err := ParseDevUsers(bad, 1000); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, pw := range []string{"", "test@1234", "Test@1234 ", "Test@123", "Test@1234\x00", "Test@1234\x00\x00"} {
		if _, ok := u.Authenticate(t.Context(), "testuser", pw); ok {
			t.Errorf("password %q accepted", pw)
		}
	}
}

// Each parsed user signs in with its own password and no other.
func FuzzDevUsers(f *testing.F) {
	f.Add("a:1,b:2", "a", "1")
	f.Add("testuser:Test@1234", "testuser", "x")
	f.Fuzz(func(t *testing.T, spec, name, pw string) {
		if len(spec) > 200 {
			return
		}
		u, err := ParseDevUsers(spec, 1)
		if err != nil {
			return
		}
		got, ok := u.Authenticate(t.Context(), name, pw)
		want := false
		for _, e := range strings.Split(spec, ",") {
			n, p, _ := strings.Cut(strings.TrimSpace(e), ":")
			if n != "" && n == name && p == pw { // empty entries are skipped
				want = true
			}
		}
		if ok != want || (ok && got.Username != name) {
			t.Fatalf("Authenticate(%q,%q) = %v, want %v", name, pw, ok, want)
		}
	})
}
