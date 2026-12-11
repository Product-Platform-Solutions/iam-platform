package oidc

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// AccessClaims are the access token claims the provider reads back.
type AccessClaims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      any    `json:"aud"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
	GrantID  string `json:"gid"`
	Sid      string `json:"sid,omitempty"`
}

var errBadAccessToken = errors.New("invalid access token")

// bearerToken reads RFC 6750 2.1 credentials. Tokens in the query string
// (2.3) are not accepted: they end up in logs.
func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Values("Authorization")
	if len(h) != 1 {
		return "", len(h) == 0
	}
	scheme, tok, ok := strings.Cut(h[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t") {
		return "", false
	}
	return tok, true
}

// ValidateAccessToken checks an access token this provider issued (sub-task
// #154): signature by a published key, typ at+jwt (RFC 9068 4), issuer,
// audience, lifetime, and that its grant was not revoked.
func (p *Provider) ValidateAccessToken(tok string) (AccessClaims, error) {
	h, payload, err := p.cfg.Keys.Verify(tok)
	if err != nil || !strings.EqualFold(h.Typ, "at+jwt") {
		return AccessClaims{}, errBadAccessToken
	}
	var c AccessClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return AccessClaims{}, errBadAccessToken
	}
	now := p.now().Unix()
	if c.Iss != p.cfg.Issuer.String() || c.Aud != p.cfg.Issuer.String() || c.Sub == "" || c.GrantID == "" ||
		c.Exp <= now || c.Iat > now+60 || c.Exp-c.Iat > int64(AccessTokenTTL/time.Second) {
		return AccessClaims{}, errBadAccessToken
	}
	if p.store.GrantRevoked(c.GrantID) || p.store.SessionEnded(c.Sid, p.now()) {
		return AccessClaims{}, errBadAccessToken
	}
	return c, nil
}

func (p *Provider) bearerError(w http.ResponseWriter, status int, code, desc string) {
	ch := `Bearer realm="` + p.cfg.Issuer.String() + `"`
	if code != "" {
		ch += `, error="` + code + `"`
		if desc != "" {
			ch += `, error_description="` + desc + `"`
		}
	}
	h := w.Header()
	h.Set("WWW-Authenticate", ch)
	h.Set("Cache-Control", "no-store")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", "WWW-Authenticate")
	h.Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]string{}
	if code != "" {
		body["error"] = code
	}
	_ = json.NewEncoder(w).Encode(body)
}

// userinfo is the UserInfo endpoint (OIDC Core 5.3).
func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, ok := bearerToken(r)
	switch {
	case !ok:
		p.bearerError(w, http.StatusBadRequest, "invalid_request", "send the token once, in the Authorization header")
		return
	case tok == "":
		p.bearerError(w, http.StatusUnauthorized, "", "") // RFC 6750 3.1: no error code
		return
	}
	c, err := p.ValidateAccessToken(tok)
	if err != nil {
		p.bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked")
		return
	}
	scopes := strings.Fields(c.Scope)
	if !slices.Contains(scopes, "openid") {
		p.bearerError(w, http.StatusForbidden, "insufficient_scope", "UserInfo needs the openid scope")
		return
	}
	u, ok := p.cfg.Users.User(r.Context(), c.Sub)
	if !ok {
		p.bearerError(w, http.StatusUnauthorized, "invalid_token", "the user no longer exists")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Access-Control-Allow-Origin", "*")
	_ = json.NewEncoder(w).Encode(ScopeClaims(u, scopes))
}

// ScopeClaims maps granted scopes to claims (OIDC Core 5.4; sub-task
// #155). sub is always returned; empty values are left out.
func ScopeClaims(u User, scopes []string) map[string]any {
	out := map[string]any{"sub": u.Sub}
	set := func(k, v string) {
		if v != "" {
			out[k] = v
		}
	}
	if slices.Contains(scopes, "profile") {
		name := strings.TrimSpace(u.GivenName + " " + u.FamilyName)
		set("name", name)
		set("given_name", u.GivenName)
		set("family_name", u.FamilyName)
		set("preferred_username", u.Username)
	}
	if slices.Contains(scopes, "email") && u.Email != "" {
		out["email"] = u.Email
		out["email_verified"] = u.EmailVerified
	}
	return out
}

// userinfoPreflight answers CORS preflight: browser apps send the token in
// the Authorization header. No cookies are involved, so any origin is fine.
func userinfoPreflight(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST")
	h.Set("Access-Control-Allow-Headers", "Authorization")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
}
