package jose

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// JWK is a public JSON Web Key (RFC 7517 4, RFC 7518 6). It has no fields
// for private parameters, so a JWK value can never carry them.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg Alg    `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`
	// RSA (RFC 7518 6.3.1)
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
	// EC (RFC 7518 6.2.1)
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// JWKSet is a JWK Set (RFC 7517 5).
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// PublicJWK describes pub as a signing JWK for alg with key ID kid.
func PublicJWK(pub crypto.PublicKey, alg Alg, kid string) (JWK, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if alg != RS256 {
			return JWK{}, fmt.Errorf("jose: an RSA key cannot be used with %q", alg)
		}
		return JWK{Kty: "RSA", Use: "sig", Alg: alg, Kid: kid, N: b64.EncodeToString(k.N.Bytes()), E: b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}, nil
	case *ecdsa.PublicKey:
		if alg != ES256 || k.Curve != elliptic.P256() {
			return JWK{}, fmt.Errorf("jose: only P-256 keys with ES256 are supported")
		}
		x, y, err := ecPoint(k)
		if err != nil {
			return JWK{}, err
		}
		return JWK{Kty: "EC", Use: "sig", Alg: alg, Kid: kid, Crv: "P-256", X: b64.EncodeToString(x), Y: b64.EncodeToString(y)}, nil
	default:
		return JWK{}, fmt.Errorf("jose: unsupported key type %T", pub)
	}
}

// ecPoint returns the 32-byte X and Y coordinates of a P-256 key.
func ecPoint(k *ecdsa.PublicKey) (x, y []byte, err error) {
	e, err := k.ECDH()
	if err != nil {
		return nil, nil, fmt.Errorf("jose: invalid EC key: %w", err)
	}
	raw := e.Bytes() // 0x04 || X || Y
	return raw[1:33], raw[33:65], nil
}

// PublicKey parses the JWK into a Go public key. It checks the key is usable
// for signatures: RSA of at least MinRSABits with a sane exponent, or a P-256
// point on the curve.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	if k.Use != "" && k.Use != "sig" {
		return nil, fmt.Errorf("jose: key use %q is not sig", k.Use)
	}
	switch k.Kty {
	case "RSA":
		if k.Alg != "" && k.Alg != RS256 {
			return nil, fmt.Errorf("jose: RSA key with alg %q", k.Alg)
		}
		n, err := b64.DecodeString(k.N)
		if err != nil || len(n) == 0 || n[0] == 0 {
			return nil, errors.New("jose: bad RSA modulus")
		}
		e, err := b64.DecodeString(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 || e[0] == 0 {
			return nil, errors.New("jose: bad RSA exponent")
		}
		ei := new(big.Int).SetBytes(e).Int64()
		if ei < 3 || ei%2 == 0 || ei > 1<<31-1 {
			return nil, errors.New("jose: bad RSA exponent")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ei)}
		if pub.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("jose: RSA key is %d bits, at least %d are required", pub.N.BitLen(), MinRSABits)
		}
		return pub, nil
	case "EC":
		if k.Crv != "P-256" || (k.Alg != "" && k.Alg != ES256) {
			return nil, fmt.Errorf("jose: EC key with crv %q alg %q", k.Crv, k.Alg)
		}
		x, errX := b64.DecodeString(k.X)
		y, errY := b64.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("jose: P-256 coordinates must be 32 bytes each")
		}
		// crypto/ecdh rejects points that are not on the curve.
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
			return nil, errors.New("jose: point is not on P-256")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	default:
		return nil, fmt.Errorf("jose: unsupported kty %q", k.Kty)
	}
}

// Thumbprint is the RFC 7638 SHA-256 JWK thumbprint of pub, base64url
// encoded. The core uses it as the key ID: it is derived from the key, so a
// kid can never point at two different keys.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	// RFC 7638 3.2: only the required members, in lexicographic order, no
	// whitespace. encoding/json writes struct fields in declaration order.
	var canon []byte
	var err error
	switch k := pub.(type) {
	case *rsa.PublicKey:
		canon, err = json.Marshal(struct {
			E   string `json:"e"`
			Kty string `json:"kty"`
			N   string `json:"n"`
		}{b64.EncodeToString(big.NewInt(int64(k.E)).Bytes()), "RSA", b64.EncodeToString(k.N.Bytes())})
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", errors.New("jose: only P-256 is supported")
		}
		x, y, perr := ecPoint(k)
		if perr != nil {
			return "", perr
		}
		canon, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{"P-256", "EC", b64.EncodeToString(x), b64.EncodeToString(y)})
	default:
		return "", fmt.Errorf("jose: unsupported key type %T", pub)
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return b64.EncodeToString(sum[:]), nil
}
