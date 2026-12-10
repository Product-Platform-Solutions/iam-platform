package oidc

import (
	"errors"
	"net/http"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/keys"
)

// Config is what the provider needs.
type Config struct {
	// Issuer is the one setting every URL is derived from.
	Issuer Issuer
	// Keys signs tokens. Ensure must have been called on it.
	Keys *keys.Manager
	// Clients are the registered relying parties.
	Clients Clients
}

// Provider is the OpenID provider.
type Provider struct {
	cfg  Config
	meta Metadata
}

// New builds a Provider.
func New(cfg Config) (*Provider, error) {
	if cfg.Keys == nil || cfg.Clients == nil {
		return nil, errors.New("oidc: Config.Keys and Config.Clients are required")
	}
	if _, err := cfg.Keys.Signing(); err != nil {
		return nil, err
	}
	return &Provider{cfg: cfg, meta: NewMetadata(cfg.Issuer)}, nil
}

// Keys returns the signing key manager.
func (p *Provider) Keys() *keys.Manager { return p.cfg.Keys }

// Metadata returns the discovery document.
func (p *Provider) Metadata() Metadata { return p.meta }

// Routes registers the provider's endpoints, under the issuer's path, with
// handle (for example (*server.Server).Handle).
func (p *Provider) Routes(handle func(pattern string, h http.Handler)) {
	iss := p.cfg.Issuer
	disc := discoveryHandler(p.meta)
	patterns := []string{
		"GET " + iss.Path() + "/.well-known/openid-configuration",
		// RFC 8414 3: the appended form (what Keycloak serves) and the
		// inserted form (3.1). For an origin-only issuer they are the same.
		"GET " + iss.Path() + "/.well-known/oauth-authorization-server",
	}
	if iss.Path() != "" {
		patterns = append(patterns, "GET /.well-known/oauth-authorization-server"+iss.Path())
	}
	for _, pat := range patterns {
		handle(pat, disc)
	}
	handle("GET "+iss.Path()+PathJWKS, http.HandlerFunc(p.jwks))
	handle("GET "+iss.Path()+PathAuthorize, http.HandlerFunc(p.authorize))
	handle("POST "+iss.Path()+PathAuthorize, http.HandlerFunc(p.authorize))
}
