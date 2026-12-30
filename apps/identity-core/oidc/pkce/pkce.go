// Package pkce implements Proof Key for Code Exchange (RFC 7636) with the
// S256 method only (RFC 9700 2.1.1: plain is not allowed).
package pkce

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

// MethodS256 is the only supported code_challenge_method.
const MethodS256 = "S256"

// ChallengeLen is the length of BASE64URL(SHA256(verifier)) without padding.
const ChallengeLen = 43

func unreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// ValidVerifier reports whether v is a code_verifier: 43 to 128 unreserved
// characters (RFC 7636 4.1).
func ValidVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !unreserved(v[i]) {
			return false
		}
	}
	return true
}

// ValidChallenge reports whether c can be an S256 challenge: exactly 43
// base64url characters that decode to 32 bytes (RFC 7636 4.2).
func ValidChallenge(c string) bool {
	if len(c) != ChallengeLen {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(c)
	return err == nil && len(b) == sha256.Size
}

// Challenge computes the S256 challenge for a verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Verify checks verifier against an S256 challenge in constant time
// (RFC 7636 4.6).
func Verify(verifier, challenge string) bool {
	if !ValidVerifier(verifier) || !ValidChallenge(challenge) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(Challenge(verifier)), []byte(challenge)) == 1
}
