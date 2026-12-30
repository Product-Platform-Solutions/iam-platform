package oidc

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
)

// OIDC Core Appendix A.6: at_hash and c_hash of the example values.
func TestLeftHashOIDCVectors(t *testing.T) {
	if got := LeftHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"); got != "77QmUPtjPfzWtF2AnpK9RQ" {
		t.Errorf("at_hash %s", got)
	}
	if got := LeftHash("Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk"); got != "LDktKdoQak3Pk0cnXxCltA" {
		t.Errorf("c_hash %s", got)
	}
}

// rpExpect is what a relying party knows when it checks an ID token.
type rpExpect struct {
	issuer, clientID, nonce, accessToken string
	maxAge                               int // -1: not requested
	now                                  time.Time
}

// validateIDToken does what OIDC Core 3.1.3.7 asks of a relying party
// (sub-task #160). keys verifies the signature.
func validateIDToken(tok string, keys func(string) (jose.Header, []byte, error), e rpExpect) (map[string]any, error) {
	h, payload, err := keys(tok)
	if err != nil {
		return nil, err
	}
	if h.Alg != jose.RS256 {
		return nil, errors.New("alg")
	}
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, err
	}
	num := func(k string) (int64, bool) {
		f, ok := c[k].(float64)
		return int64(f), ok && f == float64(int64(f))
	}
	switch aud := c["aud"].(type) {
	case string:
		if aud != e.clientID {
			return nil, errors.New("step 3: aud")
		}
	default:
		return nil, errors.New("step 3: aud type")
	}
	if c["iss"] != e.issuer {
		return nil, errors.New("step 2: iss")
	}
	if azp, ok := c["azp"]; ok && azp != e.clientID {
		return nil, errors.New("step 5: azp")
	}
	exp, ok1 := num("exp")
	iat, ok2 := num("iat")
	if !ok1 || !ok2 || e.now.Unix() >= exp || iat > e.now.Unix()+60 {
		return nil, errors.New("steps 9-10: exp/iat")
	}
	if sub, _ := c["sub"].(string); sub == "" || len(sub) > 255 {
		return nil, errors.New("sub")
	}
	if e.nonce != "" && c["nonce"] != e.nonce {
		return nil, errors.New("step 11: nonce")
	}
	if e.nonce == "" && c["nonce"] != nil {
		return nil, errors.New("unexpected nonce")
	}
	at, hasAuthTime := num("auth_time")
	if e.maxAge >= 0 && (!hasAuthTime || e.now.Unix()-at > int64(e.maxAge)) {
		return nil, errors.New("step 13: auth_time")
	}
	if e.accessToken != "" && c["at_hash"] != LeftHash(e.accessToken) {
		return nil, errors.New("3.1.3.8: at_hash")
	}
	return c, nil
}

// Story #157: iss, sub, aud, exp, iat, auth_time and the nonce sent.
func TestIDTokenClaims(t *testing.T) {
	b := newBrowser(t, "http://localhost:8081")
	v := goodAuthParams()
	v.Set("nonce", "n-0S6_WzA2Mj")
	v.Set("max_age", "300")
	signedInAt := b.now
	code := b.signIn(v)
	b.now = b.now.Add(2 * time.Second) // auth_time stays the sign-in time
	_, body := b.tokenCall(exchangeForm(code))
	e := rpExpect{issuer: "http://localhost:8081", clientID: "iam-web-app", nonce: "n-0S6_WzA2Mj", accessToken: body["access_token"].(string), maxAge: 300, now: b.now}
	c, err := validateIDToken(body["id_token"].(string), b.p.cfg.Keys.Verify, e)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "azp", "sid"} {
		if c[k] == nil {
			t.Errorf("missing %s", k)
		}
	}
	if int64(c["auth_time"].(float64)) != signedInAt.Unix() {
		t.Errorf("auth_time %v, signed in at %d", c["auth_time"], signedInAt.Unix())
	}
	sid := c["sid"].(string)
	if strings.Contains(fmt.Sprint(b.cookies), sid) {
		t.Error("sid reveals the session cookie")
	}
	// Refresh: same sub and auth_time, no nonce, new at_hash (OIDC Core 12.2).
	b.now = b.now.Add(time.Minute)
	_, r := b.tokenCall(refreshForm(body["refresh_token"].(string)))
	e2 := rpExpect{issuer: e.issuer, clientID: e.clientID, accessToken: r["access_token"].(string), maxAge: -1, now: b.now}
	c2, err := validateIDToken(r["id_token"].(string), b.p.cfg.Keys.Verify, e2)
	if err != nil {
		t.Fatal(err)
	}
	if c2["sub"] != c["sub"] || c2["auth_time"] != c["auth_time"] || c2["sid"] != c["sid"] {
		t.Errorf("refreshed %v vs %v", c2, c)
	}
	// Without a nonce in the request there is none in the token.
	v.Del("nonce")
	_, body = b.tokenCall(exchangeForm(b.signIn(v)))
	if c3, err := validateIDToken(body["id_token"].(string), b.p.cfg.Keys.Verify, rpExpect{issuer: e.issuer, clientID: e.clientID, maxAge: -1, now: b.now}); err != nil || c3["nonce"] != nil {
		t.Errorf("no nonce requested: %v %v", c3, err)
	}
}

// The validator must catch each kind of bad ID token; tokens are signed
// with the provider's real key so only the claims are wrong.
func TestIDTokenValidationNegative(t *testing.T) {
	km := testKeys(t)
	now := time.Date(2027, 1, 18, 12, 0, 0, 0, time.UTC)
	good := map[string]any{"iss": "http://localhost:8081", "sub": "u1", "aud": "iam-web-app", "azp": "iam-web-app",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "auth_time": now.Add(-time.Minute).Unix(), "nonce": "n", "at_hash": LeftHash("AT")}
	e := rpExpect{issuer: "http://localhost:8081", clientID: "iam-web-app", nonce: "n", accessToken: "AT", maxAge: 120, now: now}
	sign := func(c map[string]any) string {
		raw, _ := json.Marshal(c)
		tok, err := km.Sign("JWT", raw)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if _, err := validateIDToken(sign(good), km.Verify, e); err != nil {
		t.Fatalf("good token: %v", err)
	}
	for name, mod := range map[string]func(map[string]any){
		"wrong iss":         func(c map[string]any) { c["iss"] = "http://localhost:8080/realms/x" },
		"other audience":    func(c map[string]any) { c["aud"] = "account-console" },
		"audience array":    func(c map[string]any) { c["aud"] = []string{"iam-web-app", "x"} },
		"azp mismatch":      func(c map[string]any) { c["azp"] = "x" },
		"expired":           func(c map[string]any) { c["exp"] = now.Unix() },
		"issued in future":  func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() },
		"fractional exp":    func(c map[string]any) { c["exp"] = float64(now.Unix()) + 0.5 },
		"nonce mismatch":    func(c map[string]any) { c["nonce"] = "other" },
		"nonce missing":     func(c map[string]any) { delete(c, "nonce") },
		"auth_time too old": func(c map[string]any) { c["auth_time"] = now.Add(-time.Hour).Unix() },
		"auth_time missing": func(c map[string]any) { delete(c, "auth_time") },
		"at_hash mismatch":  func(c map[string]any) { c["at_hash"] = LeftHash("other") },
		"empty sub":         func(c map[string]any) { c["sub"] = "" },
	} {
		c := map[string]any{}
		for k, v := range good {
			c[k] = v
		}
		mod(c)
		if _, err := validateIDToken(sign(c), km.Verify, e); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Whatever nonce the client sends (as accepted at the authorization
// endpoint), the ID token carries it unchanged, and at_hash matches.
func FuzzIDTokenNonce(f *testing.F) {
	f.Add("n-0S6_WzA2Mj")
	f.Add(`"quoted"\u0000`)
	iss, _ := ParseIssuer("http://localhost:8081")
	p, _ := New(Config{Issuer: iss, Keys: testKeys(f), Clients: testClients(f), Users: testUsers(f)})
	client, _ := p.cfg.Clients.Client(f.Context(), "iam-web-app")
	f.Fuzz(func(t *testing.T, nonce string) {
		if !vschar(nonce) {
			return
		}
		now := time.Now()
		res, terr := p.issueTokens(client, "u1", []string{"openid"}, nonce, "s1", "g1", now, now)
		if terr != nil {
			t.Fatal(terr.code)
		}
		_, payload, err := p.cfg.Keys.Verify(res.IDToken)
		if err != nil {
			t.Fatal(err)
		}
		var c map[string]any
		if err := json.Unmarshal(payload, &c); err != nil || c["nonce"] != nonce || c["at_hash"] != LeftHash(res.AccessToken) {
			t.Fatalf("nonce %q -> %v", nonce, c)
		}
	})
}
