package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// ClientType is the RFC 6749 2.1 client type.
type ClientType string

// Client types.
const (
	Public       ClientType = "public"       // cannot keep a secret (browser apps)
	Confidential ClientType = "confidential" // authenticates at the token endpoint
)

// Client is a registered relying party.
type Client struct {
	ID   string
	Type ClientType
	// RedirectURIs are compared to the request byte for byte (RFC 9700
	// 4.1.3): no normalization, no wildcards, no prefix matching.
	RedirectURIs []string
	// PostLogoutRedirectURIs are the only places RP-initiated logout may
	// send the browser (story #165). Same exact matching.
	PostLogoutRedirectURIs []string
	// AuthMethod is how a confidential client authenticates:
	// client_secret_basic (default) or client_secret_post. Public: none.
	AuthMethod string
	// SecretHash is HashSecret(secret) for confidential clients; the secret
	// itself is never stored (sub-task #143).
	SecretHash []byte
}

// RedirectAllowed reports whether uri is exactly one of the client's
// registered redirect URIs.
func (c Client) RedirectAllowed(uri string) bool { return slices.Contains(c.RedirectURIs, uri) }

// PostLogoutRedirectAllowed is RedirectAllowed for post-logout URIs.
func (c Client) PostLogoutRedirectAllowed(uri string) bool {
	return slices.Contains(c.PostLogoutRedirectURIs, uri)
}

// Validate checks a registration.
func (c Client) Validate() error {
	if c.ID == "" || len(c.ID) > 128 || strings.ContainsFunc(c.ID, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
		return fmt.Errorf("client ID %q must be 1-128 printable ASCII characters without spaces", c.ID)
	}
	if c.Type != Public && c.Type != Confidential {
		return fmt.Errorf("client %s: type must be public or confidential", c.ID)
	}
	switch c.Type {
	case Public:
		if c.AuthMethod != "" && c.AuthMethod != AuthNone || len(c.SecretHash) != 0 {
			return fmt.Errorf("client %s: a public client has no secret", c.ID)
		}
	case Confidential:
		if c.AuthMethod != AuthSecretBasic && c.AuthMethod != AuthSecretPost {
			return fmt.Errorf("client %s: auth method must be client_secret_basic or client_secret_post", c.ID)
		}
		if len(c.SecretHash) != 32 {
			return fmt.Errorf("client %s: a confidential client needs a secret hash", c.ID)
		}
	}
	if len(c.RedirectURIs) == 0 {
		return fmt.Errorf("client %s: at least one redirect URI is required", c.ID)
	}
	for _, u := range append(slices.Clone(c.RedirectURIs), c.PostLogoutRedirectURIs...) {
		if err := ValidateRedirectURI(u); err != nil {
			return fmt.Errorf("client %s: %w", c.ID, err)
		}
	}
	return nil
}

// ValidateRedirectURI checks a URI may be registered: absolute, no fragment
// (RFC 6749 3.1.2), no wildcard, and https, or http on a loopback host
// (RFC 8252 7.3, RFC 9700 2.6).
func ValidateRedirectURI(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return fmt.Errorf("redirect URI %q is not a URL", s)
	case !u.IsAbs() || u.Host == "" || u.Opaque != "":
		return fmt.Errorf("redirect URI %q must be absolute", s)
	case u.Fragment != "" || strings.Contains(s, "#"):
		return fmt.Errorf("redirect URI %q must not have a fragment", s)
	case u.User != nil:
		return fmt.Errorf("redirect URI %q must not contain user information", s)
	case strings.Contains(s, "*"):
		return fmt.Errorf("redirect URI %q must not contain a wildcard", s)
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return fmt.Errorf("redirect URI %q must use https (http only on localhost)", s)
	}
	return nil
}

// Clients looks clients up by ID.
type Clients interface {
	Client(ctx context.Context, id string) (Client, bool)
}

// ClientRegistry is an in-memory Clients (P1, ADR 0004).
type ClientRegistry struct {
	mu sync.RWMutex
	m  map[string]Client
}

// NewClientRegistry validates and registers clients.
func NewClientRegistry(clients ...Client) (*ClientRegistry, error) {
	r := &ClientRegistry{m: map[string]Client{}}
	for _, c := range clients {
		if err := r.Register(c); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register adds a client. IDs are unique.
func (r *ClientRegistry) Register(c Client) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[c.ID]; ok {
		return fmt.Errorf("client %s is already registered", c.ID)
	}
	if c.Type == Confidential && c.AuthMethod == "" {
		c.AuthMethod = AuthSecretBasic
	}
	if c.Type == Public {
		c.AuthMethod = AuthNone
	}
	if err := c.Validate(); err != nil {
		return err
	}
	c.SecretHash = slices.Clone(c.SecretHash)
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	c.PostLogoutRedirectURIs = slices.Clone(c.PostLogoutRedirectURIs)
	r.m[c.ID] = c
	return nil
}

// Client returns a registered client.
func (r *ClientRegistry) Client(_ context.Context, id string) (Client, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.m[id]
	return c, ok
}

// DevClients are the local-development registrations (sub-task #124). They
// match the Keycloak realm export, so the web app and the contract suite run
// unchanged on either engine.
func DevClients() []Client {
	return []Client{
		{
			ID:                     "iam-web-app",
			Type:                   Public,
			RedirectURIs:           []string{"http://localhost:5173/", "http://localhost:5174/"},
			PostLogoutRedirectURIs: []string{"http://localhost:5173/", "http://localhost:5174/"},
		},
		// A second public client, so the suite can check that codes and
		// refresh tokens are bound to the client they were issued to.
		{
			ID:           "account-console",
			Type:         Public,
			RedirectURIs: []string{"http://localhost:5175/account/"},
		},
	}
}

var errUnknownClient = errors.New("unknown client")
