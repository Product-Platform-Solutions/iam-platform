package oidc

import (
	"net/http"
	"testing"
	"time"
)

// Story #161 criterion 1: no activity past the idle timeout means signing
// in again; activity keeps the session alive.
func TestSessionIdleTimeout(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	b.signIn(goodAuthParams())
	pol := b.p.store.Policy
	for i := 0; i < 3; i++ { // activity inside the window keeps it alive
		b.now = b.now.Add(pol.Idle - time.Minute)
		if res, page := b.authorize(goodAuthParams()); isLoginForm(res, page) {
			t.Fatalf("session ended despite activity (round %d)", i)
		}
	}
	b.now = b.now.Add(pol.Idle)
	if res, page := b.authorize(goodAuthParams()); !isLoginForm(res, page) {
		t.Fatal("idle session still signed in")
	}
}

// Story #161 criterion 2: the absolute timeout ends even an active session.
func TestSessionAbsoluteTimeout(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	b.signIn(goodAuthParams())
	pol := b.p.store.Policy
	start := b.now
	for b.now.Sub(start) < pol.Max-pol.Idle {
		b.now = b.now.Add(pol.Idle / 2)
		if res, page := b.authorize(goodAuthParams()); isLoginForm(res, page) {
			t.Fatalf("ended early at %s", b.now.Sub(start))
		}
	}
	b.now = start.Add(pol.Max)
	if res, page := b.authorize(goodAuthParams()); !isLoginForm(res, page) {
		t.Fatal("session outlived its absolute timeout")
	}
}

// Sub-task #164: tokens are bound to their session; when it times out the
// refresh token and the access token stop working.
func TestTokensEndWithSession(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	body := b.tokens()
	at, rt := body["access_token"].(string), body["refresh_token"].(string)
	// Refreshing counts as activity.
	b.now = b.now.Add(b.p.store.Policy.Idle - time.Minute)
	res, r := b.tokenCall(refreshForm(rt))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("refresh inside idle window: %v", r)
	}
	rt = r["refresh_token"].(string)
	if rec, _ := b.userinfoCall(http.MethodGet, "Bearer "+r["access_token"].(string)); rec.Code != http.StatusOK {
		t.Fatal("access token refused while session alive")
	}
	_ = at
	b.now = b.now.Add(b.p.store.Policy.Idle - time.Minute)
	b.now = b.now.Add(2 * time.Minute) // idle window passed since the refresh
	res, rb := b.tokenCall(refreshForm(rt))
	wantTokenError(t, "refresh after session timeout", res, rb, "invalid_grant", 400)

	// Access tokens die with the session, before their own expiry.
	b2 := newBrowser(t, "http://localhost:8081")
	at2 := b2.tokens()["access_token"].(string)
	var id string
	for k := range b2.p.store.sessions {
		id = k
	}
	b2.p.store.EndSession(id, b2.now)
	if rec, _ := b2.userinfoCall(http.MethodGet, "Bearer "+at2); rec.Code != http.StatusUnauthorized {
		t.Fatal("access token outlived its session")
	}
}

func TestSessionStoredServerSide(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	b.signIn(goodAuthParams())
	cookie := b.cookies["ic_session"]
	if len(cookie) != 43 {
		t.Fatalf("cookie %q is not an opaque random value", cookie)
	}
	if _, ok := b.p.store.sessions[cookie]; ok {
		t.Fatal("session stored under the cookie value itself")
	}
	if c := cookieAttrs(b.last, "ic_session"); c == nil || c.MaxAge != int(b.p.store.Policy.Max.Seconds()) {
		t.Errorf("cookie lifetime %+v", c)
	}
}

func TestSessionPolicyValidation(t *testing.T) {
	iss, _ := ParseIssuer("http://localhost:8081")
	for _, pol := range []SessionPolicy{{Idle: 0, Max: time.Hour}, {Idle: 2 * time.Hour, Max: time.Hour}} {
		st := NewStore()
		st.Policy = pol
		if _, err := New(Config{Issuer: iss, Keys: testKeys(t), Clients: testClients(t), Users: testUsers(t), Store: st}); err == nil {
			t.Errorf("%+v accepted", pol)
		}
	}
}

// Over random sequences of waits and uses, a session is alive exactly when
// both timeouts allow it.
func FuzzSessionTimeouts(f *testing.F) {
	f.Add([]byte{10, 200, 3, 90, 255})
	f.Fuzz(func(t *testing.T, waits []byte) {
		if len(waits) > 64 {
			waits = waits[:64]
		}
		s := NewStore()
		s.Policy = SessionPolicy{Idle: 30 * time.Minute, Max: 3 * time.Hour}
		start := time.Date(2027, 1, 21, 0, 0, 0, 0, time.UTC)
		v, _ := s.NewSession("u", start)
		now, last, alive := start, start, true
		for _, w := range waits {
			now = now.Add(time.Duration(w) * time.Minute / 4)
			_, ok := s.SessionByCookie(v, now)
			want := alive && now.Sub(last) < s.Policy.Idle && now.Sub(start) < s.Policy.Max
			if ok != want {
				t.Fatalf("at +%s (last activity +%s): alive=%v want %v", now.Sub(start), last.Sub(start), ok, want)
			}
			alive = want
			if ok {
				last = now
			}
		}
	})
}
