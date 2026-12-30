package oidc

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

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
	// Users checks passwords (temporary until P2).
	Users Users
	// Store keeps pending logins, sessions and codes; nil means a new
	// in-memory one.
	Store *Store
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// CORSOrigins are the browser origins (scheme://host[:port]) whose
	// single-page apps may call the token endpoint directly.
	CORSOrigins []string
}

// Provider is the OpenID provider.
type Provider struct {
	cfg   Config
	meta  Metadata
	store *Store
	now   func() time.Time
}

// New builds a Provider.
func New(cfg Config) (*Provider, error) {
	if cfg.Keys == nil || cfg.Clients == nil || cfg.Users == nil {
		return nil, errors.New("oidc: Config.Keys, Clients and Users are required")
	}
	if cfg.Store == nil {
		cfg.Store = NewStore()
	}
	if p := cfg.Store.Policy; p.Idle <= 0 || p.Max <= 0 || p.Idle > p.Max {
		return nil, errors.New("oidc: session idle timeout must be positive and not longer than the absolute timeout")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if _, err := cfg.Keys.Signing(); err != nil {
		return nil, err
	}
	return &Provider{cfg: cfg, meta: NewMetadata(cfg.Issuer), store: cfg.Store, now: cfg.Now}, nil
}

// Sweep drops expired pending logins and codes every interval until ctx
// ends.
func (p *Provider) Sweep(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.store.Sweep(p.now())
		}
	}
}

// Users returns the provider's user checker.
func (p *Provider) Users() Users { return p.cfg.Users }

// Subject validates an access token this provider issued and returns its
// subject. It lets in-process APIs accept the provider's tokens without an
// HTTP call to UserInfo.
func (p *Provider) Subject(_ context.Context, accessToken string) (string, error) {
	c, err := p.ValidateAccessToken(accessToken)
	if err != nil {
		return "", err
	}
	return c.Sub, nil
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
	handle("POST "+iss.Path()+PathLogin, http.HandlerFunc(p.login))
	handle("POST "+iss.Path()+PathToken, p.tokenCORS(http.HandlerFunc(p.token)))
	handle("OPTIONS "+iss.Path()+PathToken, p.tokenCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
	for _, m := range []string{"GET ", "POST "} {
		handle(m+iss.Path()+PathUserInfo, http.HandlerFunc(p.userinfo))
	}
	handle("OPTIONS "+iss.Path()+PathUserInfo, http.HandlerFunc(userinfoPreflight))
	handle("GET "+iss.Path()+PathEndSessn, http.HandlerFunc(p.endSession))
	handle("POST "+iss.Path()+PathEndSessn, http.HandlerFunc(p.endSession))
}

// tokenCORS lets the listed browser origins call the token endpoint, so a
// single-page app (a public client) can redeem its code. Credentials are
// never allowed: the endpoint takes no cookies.
func (p *Provider) tokenCORS(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range p.cfg.CORSOrigins {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			allowed[o] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin != "" && allowed[origin] {
			h.Set("Access-Control-Allow-Origin", origin)
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", "POST")
				h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				h.Set("Access-Control-Max-Age", "600")
			}
		} else if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
