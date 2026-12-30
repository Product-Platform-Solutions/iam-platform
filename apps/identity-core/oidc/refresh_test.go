package oidc

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func refreshForm(tok string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}, "client_id": {"iam-web-app"}}
}

// login + exchange; returns the token response body.
func (b *browser) tokens() map[string]any {
	b.t.Helper()
	res, body := b.tokenCall(exchangeForm(b.signIn(goodAuthParams())))
	if res.StatusCode != http.StatusOK || body["refresh_token"] == nil {
		b.t.Fatalf("exchange: %d %v", res.StatusCode, body)
	}
	return body
}

// Story #145: every use returns a new access and refresh token, and the old
// refresh token stops working (contract R01, R04).
func TestRefreshRotates(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	first := b.tokens()
	rt := first["refresh_token"].(string)
	if len(rt) < 43 || strings.Count(rt, ".") != 0 {
		t.Fatalf("refresh token %q is not an opaque 256-bit value", rt)
	}
	b.now = b.now.Add(time.Minute)
	res, second := b.tokenCall(refreshForm(rt))
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("refresh: %d %v", res.StatusCode, second)
	}
	if second["refresh_token"] == rt || second["access_token"] == first["access_token"] || second["refresh_token"] == nil {
		t.Fatal("R01/R04: no rotation")
	}
	idt := b.verify(second["id_token"].(string), "JWT")
	old := b.verify(first["id_token"].(string), "JWT")
	if idt["sub"] != old["sub"] || idt["iss"] != old["iss"] || idt["nonce"] != nil {
		t.Errorf("refreshed ID token %v", idt)
	}
	// The new one works.
	if res, _ := b.tokenCall(refreshForm(second["refresh_token"].(string))); res.StatusCode != http.StatusOK {
		t.Fatal("current token refused")
	}
}

// Story #149: replaying a rotated-out token revokes the family; the newest
// token stops working and the grant is marked revoked (contract R05).
func TestRefreshReuseRevokesFamily(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	first := b.tokens()
	old := first["refresh_token"].(string)
	gid := b.verify(first["access_token"].(string), "at+jwt")["gid"].(string)
	_, second := b.tokenCall(refreshForm(old))
	newer := second["refresh_token"].(string)

	res, body := b.tokenCall(refreshForm(old)) // the replay
	wantTokenError(t, "R05 replay", res, body, "invalid_grant", 400)
	res, body = b.tokenCall(refreshForm(newer))
	wantTokenError(t, "R05 newer token after replay", res, body, "invalid_grant", 400)
	if !b.p.store.GrantRevoked(gid) {
		t.Fatal("family not marked revoked")
	}
	// Replay through another client is detected too.
	b2 := newBrowser(t, "http://localhost:8081")
	old = b2.tokens()["refresh_token"].(string)
	_, second = b2.tokenCall(refreshForm(old))
	f := refreshForm(old)
	f.Set("client_id", "account-console")
	b2.tokenCall(f)
	res, body = b2.tokenCall(refreshForm(second["refresh_token"].(string)))
	wantTokenError(t, "replay via another client", res, body, "invalid_grant", 400)
	// Another family of the same user is not affected.
	b3 := newBrowser(t, "http://localhost:8081")
	b3.p, b3.mux = b2.p, b2.mux
	other := b3.tokens()["refresh_token"].(string)
	if res, _ := b3.tokenCall(refreshForm(other)); res.StatusCode != http.StatusOK {
		t.Fatal("an unrelated family was revoked")
	}
}

// R02, R03, sub-task #148 and #146.
func TestRefreshBindings(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	rt := b.tokens()["refresh_token"].(string)

	f := refreshForm(rt)
	f.Set("scope", "openid urn:example:never-granted")
	res, body := b.tokenCall(f)
	wantTokenError(t, "R02 broader scope", res, body, "invalid_scope", 400)
	// The refused request did not use the token up; a narrower scope works.
	f.Set("scope", "openid")
	res, body = b.tokenCall(f)
	if res.StatusCode != http.StatusOK || body["scope"] != "openid" {
		t.Fatalf("narrower scope: %d %v", res.StatusCode, body)
	}
	rt = body["refresh_token"].(string)

	f = refreshForm(rt)
	f.Set("client_id", "account-console")
	res, body = b.tokenCall(f)
	wantTokenError(t, "R03 other client", res, body, "invalid_grant", 400)

	// Stored only as hashes.
	b.p.store.mu.Lock()
	for k := range b.p.store.refresh {
		if k == rt {
			t.Error("refresh token stored in plain text")
		}
	}
	b.p.store.mu.Unlock()

	// Bound to its session: when the session is gone the family is dead.
	sid := ""
	for _, fam := range b.p.store.families {
		sid = fam.SessionID
	}
	b.p.store.mu.Lock()
	delete(b.p.store.sessions, sid)
	b.p.store.mu.Unlock()
	res, body = b.tokenCall(refreshForm(rt))
	wantTokenError(t, "session ended", res, body, "invalid_grant", 400)
}

func TestRefreshExpiresAndFollowsGrant(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	rt := b.tokens()["refresh_token"].(string)
	b.now = b.now.Add(RefreshTokenTTL)
	res, body := b.tokenCall(refreshForm(rt))
	wantTokenError(t, "expired family", res, body, "invalid_grant", 400)

	// A replayed authorization code revokes its grant, refresh tokens included.
	b2 := newBrowser(t, "http://localhost:8081")
	code := b2.signIn(goodAuthParams())
	_, body = b2.tokenCall(exchangeForm(code))
	rt = body["refresh_token"].(string)
	b2.tokenCall(exchangeForm(code))
	res, body = b2.tokenCall(refreshForm(rt))
	wantTokenError(t, "grant revoked by code replay", res, body, "invalid_grant", 400)
}

// Any interleaving of uses keeps at most one usable token per family, and
// after the first replay of an old token none at all.
func FuzzRefreshRotation(f *testing.F) {
	f.Add([]byte{0, 0, 1, 2, 0})
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 32 {
			ops = ops[:32]
		}
		s := NewStore()
		now := time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC)
		_, sess := s.NewSession("u", now)
		tok := s.NewFamily(Family{ID: "g", ClientID: "c", Sub: "u", Scopes: []string{"openid"}, SessionID: sess.ID, Expires: now.Add(time.Hour)})
		seen := []string{tok}
		current, revoked := tok, false
		for _, op := range ops {
			pick := seen[int(op)%len(seen)]
			_, next, err := s.UseRefresh(pick, "c", nil, now)
			if want := !revoked && pick == current; (err == nil) != want {
				t.Fatalf("use of %s: err=%v, want ok=%v", pick[:6], err, want)
			}
			if err == nil {
				current = next
				seen = append(seen, next)
			} else if pick != current {
				revoked = true
			}
		}
	})
}
