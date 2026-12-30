// Package jose is the JOSE subset the own core needs: JWS compact
// serialization (RFC 7515) with RS256 and ES256 (RFC 7518 3.3, 3.4), public
// JWKs and JWK Sets (RFC 7517) and JWK thumbprints (RFC 7638).
//
// It is written on the Go standard library (ADR 0003): the primitives come
// from crypto/rsa, crypto/ecdsa and crypto/sha256; only the encoding is ours.
//
// Verification is deliberately narrow: the caller names the algorithms it
// accepts, "none" and every HMAC algorithm are never accepted, the key always
// comes from the caller (never from jku, jwk, x5u or x5c in the token), and
// any "crit" or "b64" header makes the token invalid.
package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Alg is a JWS algorithm (RFC 7518 3.1).
type Alg string

// Supported algorithms.
const (
	RS256 Alg = "RS256" // RSASSA-PKCS1-v1_5 with SHA-256; the OIDC mandatory one
	ES256 Alg = "ES256" // ECDSA P-256 with SHA-256
)

// MaxTokenSize bounds what Verify will parse.
const MaxTokenSize = 16 << 10

// MinRSABits is the smallest RSA modulus accepted for signing or verifying
// (RFC 7518 3.3 requires 2048).
const MinRSABits = 2048

// ErrInvalid is wrapped by every verification failure, so callers can map
// them all to one protocol error without revealing which check failed.
var ErrInvalid = errors.New("jose: invalid token")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

var b64 = base64.RawURLEncoding.Strict()

// Header is the JOSE header fields the core reads or writes.
type Header struct {
	Alg Alg    `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
}

// Sign returns the compact serialization of payload signed with key. kid and
// typ go into the protected header when non-empty.
func Sign(key crypto.Signer, alg Alg, kid, typ string, payload []byte) (string, error) {
	hdr, err := json.Marshal(Header{Alg: alg, Kid: kid, Typ: typ})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hdr) + "." + b64.EncodeToString(payload)
	sig, err := signInput(key, alg, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// signInput signs the JWS signing input (RFC 7515 5.1 step 5).
func signInput(key crypto.Signer, alg Alg, input []byte) ([]byte, error) {
	digest := sha256.Sum256(input)
	switch alg {
	case RS256:
		pub, ok := key.Public().(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("jose: RS256 needs an RSA key, not %T", key.Public())
		}
		if pub.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("jose: RSA key is %d bits, at least %d are required", pub.N.BitLen(), MinRSABits)
		}
		return key.Sign(rand.Reader, digest[:], crypto.SHA256)
	case ES256:
		pub, ok := key.Public().(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return nil, fmt.Errorf("jose: ES256 needs a P-256 key, not %T", key.Public())
		}
		der, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, err
		}
		return derToRaw(der)
	default:
		return nil, fmt.Errorf("jose: unsupported algorithm %q", alg)
	}
}

// derToRaw turns an ASN.1 ECDSA signature into R||S, each 32 bytes
// (RFC 7518 3.4).
func derToRaw(der []byte) ([]byte, error) {
	r, s, err := parseECDSADER(der)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// parseECDSADER reads SEQUENCE { INTEGER r, INTEGER s } as crypto/ecdsa
// writes it (short-form lengths, positive integers).
func parseECDSADER(der []byte) (*big.Int, *big.Int, error) {
	bad := errors.New("jose: malformed ECDSA signature")
	if len(der) < 8 || der[0] != 0x30 || int(der[1]) != len(der)-2 {
		return nil, nil, bad
	}
	rest := der[2:]
	var ints [2]*big.Int
	for i := range ints {
		if len(rest) < 2 || rest[0] != 0x02 || int(rest[1]) > len(rest)-2 || rest[1] == 0 || rest[1] > 33 {
			return nil, nil, bad
		}
		n := int(rest[1])
		ints[i] = new(big.Int).SetBytes(rest[2 : 2+n])
		rest = rest[2+n:]
	}
	if len(rest) != 0 || ints[0].BitLen() > 256 || ints[1].BitLen() > 256 {
		return nil, nil, bad
	}
	return ints[0], ints[1], nil
}

// KeyFunc returns the public key to verify a token with, chosen by the
// caller from the header (normally by kid). It must not trust anything else
// in the header.
type KeyFunc func(h Header) (crypto.PublicKey, error)

// headers the core never honours: they would let the token pick its own key
// or change how it is processed (RFC 7515 4.1, 4.1.11; RFC 7797 3).
var rejectedHeaders = []string{"crit", "b64", "jku", "jwk", "x5u", "x5c", "zip", "enc"}

// Verify checks a compact JWS signed with one of algs and returns its header
// and payload. The payload is not interpreted: claim checks are the caller's.
func Verify(token string, algs []Alg, keyFn KeyFunc) (Header, []byte, error) {
	if len(token) > MaxTokenSize {
		return Header{}, nil, invalid("token is larger than %d bytes", MaxTokenSize)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Header{}, nil, invalid("compact JWS has %d parts, not 3", len(parts))
	}
	rawHdr, err := b64.DecodeString(parts[0])
	if err != nil {
		return Header{}, nil, invalid("header is not base64url")
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return Header{}, nil, invalid("payload is not base64url")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return Header{}, nil, invalid("signature is missing or not base64url")
	}
	hdr, err := parseHeader(rawHdr)
	if err != nil {
		return Header{}, nil, err
	}
	if !slices.Contains(algs, hdr.Alg) {
		return Header{}, nil, invalid("algorithm %q is not accepted", hdr.Alg)
	}
	key, err := keyFn(hdr)
	if err != nil {
		return Header{}, nil, invalid("no key: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch hdr.Alg {
	case RS256:
		pub, ok := key.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() < MinRSABits {
			return Header{}, nil, invalid("RS256 needs an RSA key of at least %d bits", MinRSABits)
		}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			return Header{}, nil, invalid("bad signature")
		}
	case ES256:
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			return Header{}, nil, invalid("ES256 needs a P-256 key")
		}
		if len(sig) != 64 {
			return Header{}, nil, invalid("ES256 signature is %d bytes, not 64", len(sig))
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return Header{}, nil, invalid("bad signature")
		}
	default:
		return Header{}, nil, invalid("unsupported algorithm %q", hdr.Alg)
	}
	return hdr, payload, nil
}

// parseHeader decodes the protected header. Duplicate members are rejected
// (RFC 7515 4 allows rejecting them; a parser that keeps the first and one
// that keeps the last could disagree about alg or kid).
func parseHeader(raw []byte) (Header, error) {
	members, err := objectMembers(raw)
	if err != nil {
		return Header{}, invalid("header: %v", err)
	}
	for _, name := range rejectedHeaders {
		if _, ok := members[name]; ok {
			return Header{}, invalid("header parameter %q is not supported", name)
		}
	}
	var h Header
	if err := json.Unmarshal(raw, &h); err != nil {
		return Header{}, invalid("header: %v", err)
	}
	if h.Alg == "" {
		return Header{}, invalid("header has no alg")
	}
	return h, nil
}

// objectMembers checks raw is one JSON object without duplicate member names
// and returns the names.
func objectMembers(raw []byte) (map[string]bool, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	names := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := tok.(string)
		if !ok {
			return nil, errors.New("bad member name")
		}
		if names[name] {
			return nil, fmt.Errorf("duplicate member %q", name)
		}
		names[name] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("trailing data after the object")
	}
	return names, nil
}
