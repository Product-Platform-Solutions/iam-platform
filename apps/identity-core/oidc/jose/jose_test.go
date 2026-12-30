package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// RFC 7515 Appendix A.2: RS256. PKCS#1 v1.5 is deterministic, so signing the
// same input with the same key must give the RFC's signature byte for byte.
const (
	rfc7515A2 = "eyJhbGciOiJSUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
	rfc7515A2N = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"
	rfc7515A2D = "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ"
	rfc7515A2P = "4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc"
	rfc7515A2Q = "uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc"

	// RFC 7515 Appendix A.3: ES256 (randomized, so verify only).
	rfc7515A3 = "eyJhbGciOiJFUzI1NiJ9" +
		".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" +
		".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
	rfc7515A3X = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
	rfc7515A3Y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"

	// RFC 7517 A.1 RSA key and its RFC 7638 3.1 thumbprint.
	rfc7638N     = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
	rfc7638Thumb = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	// RFC 7517 A.1 EC key; its thumbprint is not in an RFC, the value is the
	// one jwcrypto 1.6.3 computes (independent implementation).
	rfc7517A1X   = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"
	rfc7517A1Y   = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
	rfc7517ECTmb = "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"
)

func bi(t testing.TB, s string) *big.Int {
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return new(big.Int).SetBytes(b)
}

func a2Key(t testing.TB) *rsa.PrivateKey {
	k := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: bi(t, rfc7515A2N), E: 65537},
		D:         bi(t, rfc7515A2D),
		Primes:    []*big.Int{bi(t, rfc7515A2P), bi(t, rfc7515A2Q)},
	}
	if err := k.Validate(); err != nil {
		t.Fatal(err)
	}
	k.Precompute()
	return k
}

func fixed(k crypto.PublicKey) KeyFunc {
	return func(Header) (crypto.PublicKey, error) { return k, nil }
}

func TestRFC7515A2SignAndVerify(t *testing.T) {
	k := a2Key(t)
	parts := strings.Split(rfc7515A2, ".")
	sig, err := signInput(k, RS256, []byte(parts[0]+"."+parts[1]))
	if err != nil {
		t.Fatal(err)
	}
	if got := b64.EncodeToString(sig); got != parts[2] {
		t.Fatalf("signature differs from RFC 7515 A.2:\n got %s\nwant %s", got, parts[2])
	}
	h, payload, err := Verify(rfc7515A2, []Alg{RS256}, fixed(&k.PublicKey))
	if err != nil || h.Alg != RS256 {
		t.Fatalf("verify: %v %+v", err, h)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil || claims["iss"] != "joe" {
		t.Fatalf("payload %s", payload)
	}
}

func TestRFC7515A3Verify(t *testing.T) {
	jwk := JWK{Kty: "EC", Crv: "P-256", X: rfc7515A3X, Y: rfc7515A3Y}
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(rfc7515A3, []Alg{ES256}, fixed(pub)); err != nil {
		t.Fatal(err)
	}
}

func TestRFC7638Thumbprint(t *testing.T) {
	pub, err := JWK{Kty: "RSA", N: rfc7638N, E: "AQAB"}.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Thumbprint(pub); got != rfc7638Thumb {
		t.Errorf("RSA thumbprint %s, want %s (RFC 7638 3.1)", got, rfc7638Thumb)
	}
	ec, err := JWK{Kty: "EC", Crv: "P-256", X: rfc7517A1X, Y: rfc7517A1Y}.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := Thumbprint(ec); got != rfc7517ECTmb {
		t.Errorf("EC thumbprint %s, want %s", got, rfc7517ECTmb)
	}
}

func TestJWKRoundTrip(t *testing.T) {
	rk := a2Key(t)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, c := range []struct {
		key crypto.Signer
		alg Alg
	}{{rk, RS256}, {ek, ES256}} {
		jwk, err := PublicJWK(c.key.Public(), c.alg, "k1")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(jwk)
		for _, priv := range []string{`"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`} {
			if strings.Contains(string(raw), priv) {
				t.Errorf("JWK leaks %s: %s", priv, raw)
			}
		}
		pub, err := jwk.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		tok, err := Sign(c.key, c.alg, "k1", "JWT", []byte(`{"sub":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		h, p, err := Verify(tok, []Alg{c.alg}, fixed(pub))
		if err != nil || h.Kid != "k1" || h.Typ != "JWT" || string(p) != `{"sub":"x"}` {
			t.Errorf("%s: %v %+v %s", c.alg, err, h, p)
		}
	}
}

func hdr(s string) string { return b64.EncodeToString([]byte(s)) }

// Each case is a token that must not verify.
func TestVerifyRejects(t *testing.T) {
	rk := a2Key(t)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good, _ := Sign(rk, RS256, "k", "", []byte(`{}`))
	gp := strings.Split(good, ".")
	es, _ := Sign(ek, ES256, "k", "", []byte(`{}`))
	ep := strings.Split(es, ".")
	flip := func(s string) string {
		b, _ := b64.DecodeString(s)
		b[len(b)/2] ^= 1
		return b64.EncodeToString(b)
	}
	cases := map[string]struct {
		tok  string
		algs []Alg
		key  crypto.PublicKey
	}{
		"alg none":               {hdr(`{"alg":"none"}`) + "." + gp[1] + ".", []Alg{RS256}, &rk.PublicKey},
		"alg none with sig":      {hdr(`{"alg":"none"}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"HS256 confusion":        {hdr(`{"alg":"HS256"}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"alg not accepted":       {good, []Alg{ES256}, &rk.PublicKey},
		"RS256 token, EC key":    {good, []Alg{RS256, ES256}, &ek.PublicKey},
		"ES256 token, RSA key":   {es, []Alg{RS256, ES256}, &rk.PublicKey},
		"tampered payload":       {gp[0] + "." + hdr(`{"a":1}`) + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"tampered signature":     {gp[0] + "." + gp[1] + "." + flip(gp[2]), []Alg{RS256}, &rk.PublicKey},
		"tampered ES256":         {ep[0] + "." + ep[1] + "." + flip(ep[2]), []Alg{ES256}, &ek.PublicKey},
		"ES256 DER signature":    {ep[0] + "." + ep[1] + "." + b64.EncodeToString(append([]byte{0x30}, make([]byte, 70)...)), []Alg{ES256}, &ek.PublicKey},
		"empty signature":        {gp[0] + "." + gp[1] + ".", []Alg{RS256}, &rk.PublicKey},
		"two parts":              {gp[0] + "." + gp[1], []Alg{RS256}, &rk.PublicKey},
		"four parts":             {good + ".x", []Alg{RS256}, &rk.PublicKey},
		"padded base64":          {gp[0] + "=." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"std base64 alphabet":    {gp[0] + "." + gp[1] + "." + strings.NewReplacer("-", "+", "_", "/").Replace(gp[2]) + "+", []Alg{RS256}, &rk.PublicKey},
		"crit header":            {hdr(`{"alg":"RS256","crit":["exp"],"exp":1}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"b64 false":              {hdr(`{"alg":"RS256","b64":false}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"embedded jwk":           {hdr(`{"alg":"RS256","jwk":{}}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"jku":                    {hdr(`{"alg":"RS256","jku":"https://evil"}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"duplicate alg":          {hdr(`{"alg":"none","alg":"RS256"}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"header not object":      {hdr(`["RS256"]`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"header trailing data":   {hdr(`{"alg":"RS256"}{}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"no alg":                 {hdr(`{"kid":"k"}`) + "." + gp[1] + "." + gp[2], []Alg{RS256}, &rk.PublicKey},
		"oversized":              {strings.Repeat("a", MaxTokenSize+1), []Alg{RS256}, &rk.PublicKey},
		"no algorithms accepted": {good, nil, &rk.PublicKey},
	}
	for name, c := range cases {
		if _, _, err := Verify(c.tok, c.algs, fixed(c.key)); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	keyErr := func(Header) (crypto.PublicKey, error) { return nil, errors.New("unknown kid") }
	if _, _, err := Verify(good, []Alg{RS256}, keyErr); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kid: %v", err)
	}
}

func TestSmallRSAKeysRefused(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := Sign(small, RS256, "", "", []byte("x")); err == nil {
		t.Error("signed with a 1024-bit key")
	}
	jwk, _ := PublicJWK(&small.PublicKey, RS256, "")
	if _, err := jwk.PublicKey(); err == nil {
		t.Error("parsed a 1024-bit JWK")
	}
}

func TestJWKRejects(t *testing.T) {
	for name, k := range map[string]JWK{
		"oct":            {Kty: "oct"},
		"enc use":        {Kty: "RSA", Use: "enc", N: rfc7638N, E: "AQAB"},
		"RSA with ES256": {Kty: "RSA", Alg: ES256, N: rfc7638N, E: "AQAB"},
		"even exponent":  {Kty: "RSA", N: rfc7638N, E: "AQAA"},
		"exponent 1":     {Kty: "RSA", N: rfc7638N, E: "AQ"},
		"leading zero n": {Kty: "RSA", N: "AA" + rfc7638N, E: "AQAB"},
		"P-384":          {Kty: "EC", Crv: "P-384", X: rfc7517A1X, Y: rfc7517A1Y},
		"off curve":      {Kty: "EC", Crv: "P-256", X: rfc7517A1X, Y: rfc7517A1X},
		"short x":        {Kty: "EC", Crv: "P-256", X: "AQAB", Y: rfc7517A1Y},
	} {
		if _, err := k.PublicKey(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := PublicJWK(&rsa.PublicKey{N: big.NewInt(3), E: 3}, ES256, ""); err == nil {
		t.Error("RSA key described as ES256")
	}
}

func TestParseECDSADERRejects(t *testing.T) {
	for _, der := range [][]byte{nil, {0x30}, {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00}, {0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}} {
		if _, _, err := parseECDSADER(der); err == nil {
			t.Errorf("% x accepted", der)
		}
	}
}

// Verify never panics, and a token it accepts used an accepted algorithm.
func FuzzJWSVerify(f *testing.F) {
	k := a2Key(f)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	es, _ := Sign(ek, ES256, "e", "", []byte("{}"))
	for _, s := range []string{rfc7515A2, rfc7515A3, es, "a.b.c", "..", hdr(`{"alg":"none"}`) + ".e30."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tok string) {
		keys := func(h Header) (crypto.PublicKey, error) {
			if h.Alg == ES256 {
				return &ek.PublicKey, nil
			}
			return &k.PublicKey, nil
		}
		h, _, err := Verify(tok, []Alg{RS256, ES256}, keys)
		if err == nil && h.Alg != RS256 && h.Alg != ES256 {
			t.Fatalf("accepted alg %q", h.Alg)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Fatalf("error does not wrap ErrInvalid: %v", err)
		}
	})
}

// PublicKey never panics and only returns keys that verify what they sign
// in shape: RSA >= 2048 bits, or P-256.
func FuzzJWKPublicKey(f *testing.F) {
	f.Add([]byte(`{"kty":"RSA","n":"` + rfc7638N + `","e":"AQAB"}`))
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"` + rfc7517A1X + `","y":"` + rfc7517A1Y + `"}`))
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"","y":""}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var k JWK
		if json.Unmarshal(raw, &k) != nil {
			return
		}
		pub, err := k.PublicKey()
		if err != nil {
			return
		}
		switch p := pub.(type) {
		case *rsa.PublicKey:
			if p.N.BitLen() < MinRSABits || p.E < 3 {
				t.Fatalf("weak RSA key accepted")
			}
		case *ecdsa.PublicKey:
			if !p.Curve.IsOnCurve(p.X, p.Y) {
				t.Fatalf("off-curve point accepted")
			}
		default:
			t.Fatalf("unexpected key %T", pub)
		}
		if _, err := Thumbprint(pub); err != nil {
			t.Fatalf("accepted key has no thumbprint: %v", err)
		}
	})
}
