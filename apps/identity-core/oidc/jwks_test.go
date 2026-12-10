package oidc

import (
	"context"
	"crypto"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/keys"
)

func fetchJWKS(t *testing.T, mux http.Handler, hdr map[string]string) (*httptest.ResponseRecorder, jose.JWKSet) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8081"+PathJWKS, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var set jose.JWKSet
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
			t.Fatal(err)
		}
	}
	return rec, set
}

// The checks of tests/oidc-contract/test/02-jwks.test.js (K01-K04), plus:
// the published key verifies what the provider signs.
func TestJWKSEndpoint(t *testing.T) {
	p, mux := newTestProvider(t, "http://localhost:8081")
	rec, set := fetchJWKS(t, mux, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if p.Metadata().JWKSURI != "http://localhost:8081"+PathJWKS {
		t.Fatalf("jwks_uri %s", p.Metadata().JWKSURI)
	}
	// K01, K02
	if len(set.Keys) == 0 {
		t.Fatal("K01: no keys")
	}
	var rs256 int
	kids := map[string]bool{}
	for _, k := range set.Keys {
		if k.Kty == "" || k.Kid == "" || k.Use != "sig" {
			t.Errorf("K01: key %+v", k)
		}
		if k.Kty == "RSA" && k.Alg == jose.RS256 && k.N != "" && k.E != "" {
			rs256++
		}
		if kids[k.Kid] {
			t.Errorf("K04: duplicate kid %s", k.Kid)
		}
		kids[k.Kid] = true
	}
	if rs256 == 0 {
		t.Error("K02: no RS256 key")
	}
	// K03: look at the raw body, not the struct (which cannot hold them).
	var raw struct{ Keys []map[string]any }
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	for _, k := range raw.Keys {
		for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"} {
			if _, ok := k[priv]; ok {
				t.Errorf("K03: private member %q published", priv)
			}
		}
	}
	// Every active key is listed with its key ID.
	for _, k := range p.cfg.Keys.Keys() {
		if !kids[k.ID] {
			t.Errorf("key %s is not published", k.ID)
		}
	}
	// A token from the provider verifies with only the published set.
	tok, err := p.cfg.Keys.Sign("JWT", []byte(`{"sub":"u1"}`))
	if err != nil {
		t.Fatal(err)
	}
	byKid := func(h jose.Header) (crypto.PublicKey, error) {
		for _, k := range set.Keys {
			if k.Kid == h.Kid {
				return k.PublicKey()
			}
		}
		return nil, jose.ErrInvalid
	}
	if _, _, err := jose.Verify(tok, []jose.Alg{jose.RS256}, byKid); err != nil {
		t.Fatalf("published key does not verify a provider token: %v", err)
	}
}

func TestJWKSCacheHeaders(t *testing.T) {
	_, mux := newTestProvider(t, "http://localhost:8081")
	rec, _ := fetchJWKS(t, mux, nil)
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control %q", got)
	}
	etag := rec.Header().Get("ETag")
	if !strings.HasPrefix(etag, `"`) || len(etag) < 10 {
		t.Fatalf("ETag %q", etag)
	}
	again, _ := fetchJWKS(t, mux, nil)
	if again.Header().Get("ETag") != etag {
		t.Error("ETag changes between requests for the same keys")
	}
	for _, inm := range []string{etag, "W/" + etag, `"x", ` + etag, "*"} {
		if r, _ := fetchJWKS(t, mux, map[string]string{"If-None-Match": inm}); r.Code != http.StatusNotModified || r.Body.Len() != 0 {
			t.Errorf("If-None-Match %s -> %d", inm, r.Code)
		}
	}
	for _, inm := range []string{`"other"`, "", etag[:len(etag)-1]} {
		if r, _ := fetchJWKS(t, mux, map[string]string{"If-None-Match": inm}); r.Code != http.StatusOK {
			t.Errorf("If-None-Match %q -> %d", inm, r.Code)
		}
	}
}

func TestJWKSNegative(t *testing.T) {
	_, mux := newTestProvider(t, "http://localhost:8081")
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(m, "http://localhost:8081"+PathJWKS, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s -> %d", m, rec.Code)
		}
	}
}

// RFC 7517 A.1: of the example set, the RSA key is a usable signing key and
// the EC key (use "enc") is not.
func TestRFC7517A1Set(t *testing.T) {
	const set = `{"keys":[
	  {"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"1"},
	  {"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}]}`
	var s jose.JWKSet
	if err := json.Unmarshal([]byte(set), &s); err != nil || len(s.Keys) != 2 {
		t.Fatal(err)
	}
	if _, err := s.Keys[0].PublicKey(); err == nil {
		t.Error("encryption key accepted for signatures")
	}
	pub, err := s.Keys[1].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := jose.PublicJWK(pub, jose.RS256, "2011-04-29"); again.N != s.Keys[1].N || again.E != "AQAB" {
		t.Error("RSA key does not round-trip")
	}
}

// If-None-Match parsing never matches a value that is not the ETag (or *).
func FuzzETagMatches(f *testing.F) {
	for _, s := range []string{`"abc"`, `W/"abc"`, `"x", "abc"`, "*", "", `"abc`, ",,,"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, header string) {
		const etag = `"abc"`
		got := etagMatches(header, etag)
		want := false
		for _, v := range strings.Split(header, ",") {
			v = strings.TrimSpace(v)
			if v == etag || v == "W/"+etag || v == "*" {
				want = true
			}
		}
		if got && !want {
			t.Fatalf("%q matched", header)
		}
	})
}

// Story #119 through the endpoint: the retired key stays in the JWKS during
// the overlap and disappears after it.
func TestJWKSAcrossRotation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	s, _ := keys.NewSealer(make([]byte, 32))
	km, _ := keys.NewManager(keys.Options{Store: keys.NewMemory(), Sealer: s, Alg: jose.ES256, Now: func() time.Time { return now }})
	if err := km.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	iss, _ := ParseIssuer("http://localhost:8081")
	p, err := New(Config{Issuer: iss, Keys: km, Clients: testClients(t), Users: testUsers(t)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	p.Routes(func(pat string, h http.Handler) { mux.Handle(pat, h) })
	kids := func() []string {
		_, set := fetchJWKS(t, mux, nil)
		var out []string
		for _, k := range set.Keys {
			out = append(out, k.Kid)
		}
		return out
	}
	old, _ := km.Signing()
	rec, _ := fetchJWKS(t, mux, nil)
	etag := rec.Header().Get("ETag")
	if _, err := km.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	cur, _ := km.Signing()
	if got := kids(); len(got) != 2 || got[0] != cur.ID || got[1] != old.ID {
		t.Fatalf("during overlap %v", got)
	}
	if r, _ := fetchJWKS(t, mux, map[string]string{"If-None-Match": etag}); r.Code != http.StatusOK {
		t.Error("ETag did not change after rotation")
	}
	now = now.Add(25 * time.Hour)
	if _, err := km.Prune(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := kids(); len(got) != 1 || got[0] != cur.ID {
		t.Fatalf("after overlap %v", got)
	}
}
