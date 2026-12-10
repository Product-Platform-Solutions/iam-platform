package oidc

import (
	"net/http"
)

// Config is what the provider needs.
type Config struct {
	// Issuer is the one setting every URL is derived from.
	Issuer Issuer
}

// Provider is the OpenID provider.
type Provider struct {
	cfg  Config
	meta Metadata
}

// New builds a Provider.
func New(cfg Config) (*Provider, error) {
	return &Provider{cfg: cfg, meta: NewMetadata(cfg.Issuer)}, nil
}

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
}
