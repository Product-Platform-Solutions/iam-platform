package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Client authentication methods (OIDC Core 9, RFC 6749 2.3.1).
const (
	AuthNone        = "none"
	AuthSecretBasic = "client_secret_basic"
	AuthSecretPost  = "client_secret_post"
)

// MinSecretLen is the shortest client secret accepted: secrets are
// generated, not chosen, so 32 characters of base64url is 192 bits.
const MinSecretLen = 32

// HashSecret returns what the registry stores for a client secret
// (sub-task #143). Client secrets are long random values, not passwords,
// so one SHA-256 is enough: there is nothing to brute-force.
func HashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte("identity-core client secret v1|" + secret))
	return sum[:]
}

// NewClientSecret makes a random secret for a confidential client.
func NewClientSecret() string { return newSecret() }

func (c Client) secretMatches(secret string) bool {
	return len(c.SecretHash) == sha256.Size && subtle.ConstantTimeCompare(HashSecret(secret), c.SecretHash) == 1
}

// parseBasic reads RFC 6749 2.3.1 Basic credentials: both parts are
// form-urlencoded before being joined and base64 encoded.
func parseBasic(header string) (id, secret string, err error) {
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", errors.New("not Basic")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return "", "", err
	}
	encID, encSecret, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", errors.New("no colon")
	}
	if id, err = url.QueryUnescape(encID); err != nil {
		return "", "", err
	}
	if secret, err = url.QueryUnescape(encSecret); err != nil {
		return "", "", err
	}
	if id == "" {
		return "", "", errors.New("empty client ID")
	}
	return id, secret, nil
}

// authenticateClient identifies and authenticates the client at the token
// endpoint (RFC 6749 2.3, 3.2.1; sub-task #142). One method per request;
// a confidential client must use the method it registered.
func (p *Provider) authenticateClient(r *http.Request, form map[string][]string) (Client, *tokenError) {
	invalid := &tokenError{http.StatusUnauthorized, "invalid_client", "client authentication failed"}
	bodyID, bodySecret := first(form, "client_id"), first(form, "client_secret")
	_, hasBodySecret := form["client_secret"]
	var id, secret, method string
	if h := r.Header.Get("Authorization"); h != "" {
		if hasBodySecret {
			return Client{}, badRequest("invalid_request", "use one client authentication method")
		}
		bid, bsecret, err := parseBasic(h)
		if err != nil || (bodyID != "" && bodyID != bid) {
			return Client{}, invalid
		}
		id, secret, method = bid, bsecret, AuthSecretBasic
	} else if hasBodySecret {
		id, secret, method = bodyID, bodySecret, AuthSecretPost
	} else {
		id, method = bodyID, AuthNone
	}
	if id == "" {
		return Client{}, invalid
	}
	c, ok := p.cfg.Clients.Client(r.Context(), id)
	if !ok {
		// Same work as a real check, so unknown IDs are not told apart by time.
		_ = Client{SecretHash: make([]byte, sha256.Size)}.secretMatches(secret)
		return Client{}, invalid
	}
	switch c.Type {
	case Public:
		if method != AuthNone {
			return Client{}, invalid
		}
	case Confidential:
		if method != c.AuthMethod || !c.secretMatches(secret) {
			return Client{}, invalid
		}
	default:
		return Client{}, invalid
	}
	return c, nil
}
