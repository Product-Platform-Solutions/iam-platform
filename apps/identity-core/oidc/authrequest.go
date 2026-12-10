package oidc

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/pkce"
)

// AuthRequest is a validated authorization request.
type AuthRequest struct {
	ClientID      string
	RedirectURI   string
	Scopes        []string
	State         string
	Nonce         string
	CodeChallenge string
	Prompt        []string
	// MaxAge is -1 when absent.
	MaxAge int
}

// authError is an RFC 6749 4.1.2.1 / OIDC Core 3.1.2.6 error, returned to
// the client by redirect once the redirect URI is trusted.
type authError struct{ code, desc string }

// maxParamLen bounds state, nonce and other free-text parameters.
const maxParamLen = 512

// vschar reports whether s is non-empty printable ASCII (RFC 6749 A.5,
// A.11 VSCHAR).
func vschar(s string) bool {
	if s == "" || len(s) > maxParamLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

var supportedScopes = []string{"openid", "profile", "email", "offline_access"}

// parseAuthRequest validates everything after client_id and redirect_uri
// (story #127). The order follows the specs: OIDC 6.1/6.2 unsupported
// features first, then response_type, then the rest.
func parseAuthRequest(client Client, redirectURI string, q url.Values) (AuthRequest, *authError) {
	for name := range q {
		if len(q[name]) > 1 {
			return AuthRequest{}, &authError{"invalid_request", "parameter " + name + " is repeated"}
		}
	}
	get := q.Get
	switch {
	case q.Has("request"):
		return AuthRequest{}, &authError{"request_not_supported", ""}
	case q.Has("request_uri"):
		return AuthRequest{}, &authError{"request_uri_not_supported", ""}
	case q.Has("registration"):
		return AuthRequest{}, &authError{"registration_not_supported", ""}
	}
	if rt := get("response_type"); rt != "code" {
		if rt == "" {
			return AuthRequest{}, &authError{"invalid_request", "response_type is required"}
		}
		// Implicit and hybrid flows are not offered (RFC 9700 2.1.2).
		return AuthRequest{}, &authError{"unsupported_response_type", "only response_type=code is supported"}
	}
	if rm := get("response_mode"); rm != "" && rm != "query" {
		return AuthRequest{}, &authError{"invalid_request", "only response_mode=query is supported"}
	}
	req := AuthRequest{ClientID: client.ID, RedirectURI: redirectURI, MaxAge: -1}
	if s := get("state"); s != "" {
		if !vschar(s) {
			return AuthRequest{}, &authError{"invalid_request", "state is too long or has invalid characters"}
		}
		req.State = s
	}
	if n := get("nonce"); n != "" {
		if !vschar(n) {
			return AuthRequest{}, &authError{"invalid_request", "nonce is too long or has invalid characters"}
		}
		req.Nonce = n
	}
	scopes := strings.Fields(get("scope"))
	if !slices.Contains(scopes, "openid") {
		return AuthRequest{}, &authError{"invalid_scope", "scope must include openid"}
	}
	for _, s := range scopes {
		if !slices.Contains(supportedScopes, s) {
			return AuthRequest{}, &authError{"invalid_scope", "unsupported scope"}
		}
		if !slices.Contains(req.Scopes, s) {
			req.Scopes = append(req.Scopes, s)
		}
	}
	// PKCE is required for every client, S256 only (RFC 9700 2.1.1).
	// A missing method means plain (RFC 7636 4.3), so it is refused too.
	cc, method := get("code_challenge"), get("code_challenge_method")
	switch {
	case cc == "":
		return AuthRequest{}, &authError{"invalid_request", "code_challenge is required (PKCE)"}
	case method != pkce.MethodS256:
		return AuthRequest{}, &authError{"invalid_request", "code_challenge_method must be S256"}
	case !pkce.ValidChallenge(cc):
		return AuthRequest{}, &authError{"invalid_request", "code_challenge is not a valid S256 challenge"}
	}
	req.CodeChallenge = cc
	if p := get("prompt"); p != "" {
		for _, v := range strings.Fields(p) {
			if !slices.Contains([]string{"none", "login", "consent", "select_account"}, v) {
				return AuthRequest{}, &authError{"invalid_request", "unsupported prompt value"}
			}
			req.Prompt = append(req.Prompt, v)
		}
		if slices.Contains(req.Prompt, "none") && len(req.Prompt) > 1 {
			return AuthRequest{}, &authError{"invalid_request", "prompt=none cannot be combined"}
		}
	}
	if ma := get("max_age"); ma != "" {
		n, err := strconv.Atoi(ma)
		if err != nil || n < 0 {
			return AuthRequest{}, &authError{"invalid_request", "max_age must be a non-negative integer"}
		}
		req.MaxAge = n
	}
	return req, nil
}
