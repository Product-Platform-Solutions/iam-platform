// Package oidc is the own core's OpenID provider: discovery, keys, the
// authorization and token endpoints, UserInfo and sessions (P1, epic #28).
//
// Everything here is the Go standard library (ADR 0003, ADR 0004).
package oidc

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Issuer is the provider's issuer identifier (OIDC Core 1, RFC 8414 2): an
// https URL with no query or fragment. Every endpoint URL is derived from it,
// so one setting (ISSUER) configures them all (sub-task #109).
//
// Plain http is accepted only for loopback hosts (localhost, 127.0.0.0/8,
// ::1), which is what local development and the contract suite in CI use.
type Issuer struct {
	raw  string
	u    *url.URL
	path string // u.Path without a trailing slash; "" for an origin-only issuer
}

// ParseIssuer checks s and returns it as an Issuer. The value is kept byte
// for byte: discovery must return exactly what clients were configured with
// (OIDC Discovery 4.3).
func ParseIssuer(s string) (Issuer, error) {
	if s == "" {
		return Issuer{}, errors.New("issuer is empty")
	}
	if strings.TrimSpace(s) != s {
		return Issuer{}, errors.New("issuer has leading or trailing spaces")
	}
	u, err := url.Parse(s)
	if err != nil {
		return Issuer{}, fmt.Errorf("issuer is not a URL: %w", err)
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return Issuer{}, fmt.Errorf("issuer scheme must be https, not %q", u.Scheme)
	case u.Opaque != "" || u.Host == "":
		return Issuer{}, errors.New("issuer must be an absolute URL with a host")
	case u.User != nil:
		return Issuer{}, errors.New("issuer must not contain user information")
	case u.RawQuery != "" || u.ForceQuery:
		return Issuer{}, errors.New("issuer must not have a query (RFC 8414 2)")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return Issuer{}, errors.New("issuer must not have a fragment (RFC 8414 2)")
	case u.RawPath != "" || strings.Contains(u.Path, "%"):
		return Issuer{}, errors.New("issuer path must not contain escaped characters")
	case strings.HasSuffix(u.Path, "/"):
		return Issuer{}, errors.New("issuer must not end with a slash: clients compare it byte for byte")
	case strings.Contains(u.Path, "//") || strings.Contains(u.Path+"/", "/./") || strings.Contains(u.Path+"/", "/../"):
		return Issuer{}, errors.New("issuer path must be clean (no empty, . or .. segments)")
	case strings.ContainsAny(u.Path, " {}\\"):
		return Issuer{}, errors.New("issuer path has characters that cannot be routed")
	case u.Scheme == "http" && !isLoopback(u.Hostname()):
		return Issuer{}, fmt.Errorf("issuer must use https; http is allowed only for localhost, not %q", u.Hostname())
	}
	if u.String() != s {
		return Issuer{}, fmt.Errorf("issuer is not in canonical form (expected %q)", u.String())
	}
	return Issuer{raw: s, u: u, path: u.Path}, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// String returns the issuer exactly as configured.
func (i Issuer) String() string { return i.raw }

// Path is the issuer's path ("" when the issuer is an origin). Routes are
// served under it.
func (i Issuer) Path() string { return i.path }

// URL returns the absolute URL of a provider route: the issuer followed by
// p, which must start with a slash.
func (i Issuer) URL(p string) string { return i.raw + p }

// OpenIDConfigurationURL is where OpenID Connect Discovery 1.0 section 4
// says the document lives: the issuer with /.well-known/openid-configuration
// appended.
func (i Issuer) OpenIDConfigurationURL() string {
	return i.URL("/.well-known/openid-configuration")
}

// AuthorizationServerMetadataURL is the RFC 8414 section 3.1 location: the
// well-known segment is inserted between the host and the issuer's path.
func (i Issuer) AuthorizationServerMetadataURL() string {
	return i.u.Scheme + "://" + i.u.Host + "/.well-known/oauth-authorization-server" + i.path
}
