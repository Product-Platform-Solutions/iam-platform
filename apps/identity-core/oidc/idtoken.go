package oidc

import (
	"crypto/sha256"
	"encoding/base64"
)

// LeftHash is the OIDC Core 3.1.3.6 / 3.3.2.11 hash used for at_hash and
// c_hash with SHA-256 algorithms (RS256, ES256): the left half of the
// SHA-256 of the ASCII value, base64url without padding.
func LeftHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:sha256.Size/2])
}

// sessionSID is the sid claim for a session (OIDC Front-/Back-Channel
// Logout). It is derived from, but is not, the store key, so a sid in a
// token cannot be used to look a session up or forge its cookie.
func sessionSID(sessionID string) string {
	sum := sha256.Sum256([]byte("identity-core sid v1|" + sessionID))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// idTokenClaims builds the ID token payload (OIDC Core 2; sub-tasks #158,
// #159): iss, sub, aud, azp, exp, iat, auth_time, nonce (when the request
// had one), at_hash and sid.
func (p *Provider) idTokenClaims(client Client, sub, nonce, sessionID, accessToken string, authTime, iat, exp int64) map[string]any {
	c := map[string]any{
		"iss": p.cfg.Issuer.String(), "sub": sub, "aud": client.ID, "azp": client.ID,
		"iat": iat, "exp": exp, "auth_time": authTime,
		"at_hash": LeftHash(accessToken),
	}
	if nonce != "" {
		c["nonce"] = nonce
	}
	if sessionID != "" {
		c["sid"] = sessionSID(sessionID)
	}
	return c
}
