package oidc

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/pkce"
)

// Token lifetimes.
const (
	AccessTokenTTL = 10 * time.Minute
	IDTokenTTL     = 10 * time.Minute
)

// tokenError is an RFC 6749 5.2 error response.
type tokenError struct {
	status int
	code   string
	desc   string
}

func (e *tokenError) write(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	if e.status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", `Basic realm="token", charset="UTF-8"`)
	}
	w.WriteHeader(e.status)
	body := map[string]string{"error": e.code}
	if e.desc != "" {
		body["error_description"] = e.desc
	}
	_ = json.NewEncoder(w).Encode(body)
}

func badRequest(code, desc string) *tokenError {
	return &tokenError{http.StatusBadRequest, code, desc}
}

// TokenResponse is the RFC 6749 5.1 / OIDC Core 3.1.3.3 success body.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// token is the token endpoint (RFC 6749 3.2, OIDC Core 3.1.3).
func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	res, terr := p.tokenRequest(w, r)
	if terr != nil {
		terr.write(w)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(res)
}

func (p *Provider) tokenRequest(w http.ResponseWriter, r *http.Request) (TokenResponse, *tokenError) {
	ct := r.Header.Get("Content-Type")
	if mt, _, _ := strings.Cut(ct, ";"); !strings.EqualFold(strings.TrimSpace(mt), "application/x-www-form-urlencoded") {
		return TokenResponse{}, badRequest("invalid_request", "the body must be application/x-www-form-urlencoded")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		return TokenResponse{}, badRequest("invalid_request", "the body could not be read")
	}
	if len(r.URL.RawQuery) > 0 {
		return TokenResponse{}, badRequest("invalid_request", "parameters must be in the body, not the query")
	}
	form := r.PostForm
	for name, vals := range form {
		if len(vals) > 1 {
			return TokenResponse{}, badRequest("invalid_request", "parameter "+name+" is repeated")
		}
	}
	client, terr := p.authenticateClient(r, form)
	if terr != nil {
		return TokenResponse{}, terr
	}
	switch gt := form.Get("grant_type"); gt {
	case "":
		return TokenResponse{}, badRequest("invalid_request", "grant_type is required")
	case "authorization_code":
		return p.codeGrant(client, form)
	case "refresh_token":
		if form.Get("refresh_token") == "" {
			return TokenResponse{}, badRequest("invalid_request", "refresh_token is required")
		}
		// No refresh tokens are issued before story #145.
		return TokenResponse{}, badRequest("invalid_grant", "unknown refresh token")
	default:
		// The password and implicit grants are never offered (RFC 9700 2.4).
		return TokenResponse{}, badRequest("unsupported_grant_type", "")
	}
}

// authenticateClient identifies the client (RFC 6749 3.2.1). Public clients
// send only client_id. Confidential clients authenticate in story #141.
func (p *Provider) authenticateClient(r *http.Request, form map[string][]string) (Client, *tokenError) {
	invalid := &tokenError{http.StatusUnauthorized, "invalid_client", "client authentication failed"}
	if _, _, basic := r.BasicAuth(); basic || r.Header.Get("Authorization") != "" {
		return Client{}, invalid
	}
	id := first(form, "client_id")
	if id == "" {
		return Client{}, invalid
	}
	c, ok := p.cfg.Clients.Client(r.Context(), id)
	if !ok || c.Type != Public || first(form, "client_secret") != "" {
		return Client{}, invalid
	}
	return c, nil
}

func first(form map[string][]string, k string) string {
	if v := form[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// codeGrant redeems an authorization code (RFC 6749 4.1.3, RFC 7636 4.6).
func (p *Provider) codeGrant(client Client, form map[string][]string) (TokenResponse, *tokenError) {
	code, redirectURI, verifier := first(form, "code"), first(form, "redirect_uri"), first(form, "code_verifier")
	switch {
	case code == "":
		return TokenResponse{}, badRequest("invalid_request", "code is required")
	case redirectURI == "":
		return TokenResponse{}, badRequest("invalid_request", "redirect_uri is required")
	case verifier == "":
		return TokenResponse{}, badRequest("invalid_request", "code_verifier is required (PKCE)")
	}
	now := p.now()
	// The code is consumed whatever happens next: a code that failed a
	// check must not be tried again.
	ac, ok := p.store.TakeCode(code, now)
	invalid := badRequest("invalid_grant", "the code is invalid, expired, already used, or was issued to another client or redirect URI")
	if !ok || ac.ClientID != client.ID || ac.RedirectURI != redirectURI || !pkce.Verify(verifier, ac.CodeChallenge) {
		if ok {
			p.store.RevokeGrant(ac.GrantID, now)
		}
		return TokenResponse{}, invalid
	}
	return p.issueTokens(client, ac.Sub, ac.Scopes, ac.Nonce, ac.SessionID, ac.GrantID, ac.AuthTime, now)
}

// issueTokens signs the access and ID tokens for a grant.
func (p *Provider) issueTokens(client Client, sub string, scopes []string, nonce, sid, grantID string, authTime, now time.Time) (TokenResponse, *tokenError) {
	scope := strings.Join(scopes, " ")
	at, err := p.signJWT("at+jwt", map[string]any{
		"iss": p.cfg.Issuer.String(), "sub": sub, "aud": p.cfg.Issuer.String(),
		"client_id": client.ID, "scope": scope, "jti": newSecret()[:22],
		"iat": now.Unix(), "exp": now.Add(AccessTokenTTL).Unix(), "gid": grantID,
	})
	if err != nil {
		return TokenResponse{}, &tokenError{http.StatusInternalServerError, "server_error", ""}
	}
	idClaims := map[string]any{
		"iss": p.cfg.Issuer.String(), "sub": sub, "aud": client.ID,
		"iat": now.Unix(), "exp": now.Add(IDTokenTTL).Unix(),
	}
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	idt, err := p.signJWT("JWT", idClaims)
	if err != nil {
		return TokenResponse{}, &tokenError{http.StatusInternalServerError, "server_error", ""}
	}
	return TokenResponse{AccessToken: at, TokenType: "Bearer", ExpiresIn: int(AccessTokenTTL.Seconds()), IDToken: idt, Scope: scope}, nil
}

func (p *Provider) signJWT(typ string, claims map[string]any) (string, error) {
	b, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return p.cfg.Keys.Sign(typ, b)
}
