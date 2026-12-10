package oidc

import (
	"net/url"
	"strings"
	"testing"
)

// Examples from the specifications.
func TestIssuerWellKnownURLsSpecVectors(t *testing.T) {
	cases := []struct {
		issuer, openid, oauth string
	}{
		// OpenID Connect Discovery 1.0 section 4.1, non-normative examples.
		{"https://example.com", "https://example.com/.well-known/openid-configuration", "https://example.com/.well-known/oauth-authorization-server"},
		{"https://example.com/issuer1", "https://example.com/issuer1/.well-known/openid-configuration",
			// RFC 8414 section 3.1: "https://example.com/.well-known/oauth-authorization-server/issuer1"
			"https://example.com/.well-known/oauth-authorization-server/issuer1"},
		// What the contract suite uses in CI.
		{"http://localhost:8081", "http://localhost:8081/.well-known/openid-configuration", "http://localhost:8081/.well-known/oauth-authorization-server"},
	}
	for _, c := range cases {
		iss, err := ParseIssuer(c.issuer)
		if err != nil {
			t.Fatalf("%s: %v", c.issuer, err)
		}
		if iss.String() != c.issuer {
			t.Errorf("String() = %q, want %q", iss.String(), c.issuer)
		}
		if got := iss.OpenIDConfigurationURL(); got != c.openid {
			t.Errorf("%s: openid-configuration %q, want %q", c.issuer, got, c.openid)
		}
		if got := iss.AuthorizationServerMetadataURL(); got != c.oauth {
			t.Errorf("%s: RFC 8414 URL %q, want %q", c.issuer, got, c.oauth)
		}
	}
}

func TestParseIssuerAccepts(t *testing.T) {
	for _, s := range []string{
		"https://idp.example.com",
		"https://idp.example.com:8443/realms/iam-platform",
		"http://localhost:8081",
		"http://127.0.0.1:8081",
		"http://[::1]:8081/x",
	} {
		if _, err := ParseIssuer(s); err != nil {
			t.Errorf("%q rejected: %v", s, err)
		}
	}
}

func TestParseIssuerRejects(t *testing.T) {
	for _, s := range []string{
		"",
		" https://idp.example.com",
		"idp.example.com",
		"/relative",
		"ftp://idp.example.com",
		"http://idp.example.com",          // http only on loopback
		"http://localhost.evil.com",       // not loopback
		"https://idp.example.com/",        // trailing slash
		"https://idp.example.com/a/",      // trailing slash
		"https://idp.example.com?x=1",     // query (RFC 8414 2)
		"https://idp.example.com?",        // empty query
		"https://idp.example.com#frag",    // fragment (RFC 8414 2)
		"https://idp.example.com#",        // empty fragment
		"https://user:pw@idp.example.com", // credentials
		"https://idp.example.com/a%2Fb",   // escaped path
		"https://idp.example.com//a",      // empty segment
		"https://idp.example.com/a/../b",  // dot segment
		"https://idp.example.com/a/./b",   // dot segment
		"https://idp.example.com/{x}",     // mux wildcard
		"HTTPS://idp.example.com",         // not canonical
		"https:idp.example.com",           // opaque
	} {
		if _, err := ParseIssuer(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestIssuerURL(t *testing.T) {
	iss, _ := ParseIssuer("https://idp.example.com/t1")
	if got := iss.URL(PathToken); got != "https://idp.example.com/t1/oauth2/token" {
		t.Errorf("URL = %q", got)
	}
	if iss.Path() != "/t1" {
		t.Errorf("Path = %q", iss.Path())
	}
}

// Whatever the input, an accepted issuer keeps its bytes, has no query or
// fragment, uses https (or http on loopback) and its derived URLs stay on its
// origin.
func FuzzParseIssuer(f *testing.F) {
	for _, s := range []string{"https://example.com", "https://example.com/issuer1", "http://localhost:8081", "https://a?b#c", "http://[::1]/x", "https://%zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		iss, err := ParseIssuer(s)
		if err != nil {
			return
		}
		if iss.String() != s {
			t.Fatalf("changed %q to %q", s, iss.String())
		}
		u, err := url.Parse(s)
		if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.HasSuffix(s, "/") {
			t.Fatalf("accepted bad issuer %q", s)
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
			t.Fatalf("accepted insecure issuer %q", s)
		}
		for _, d := range []string{iss.OpenIDConfigurationURL(), iss.AuthorizationServerMetadataURL(), iss.URL(PathJWKS)} {
			du, err := url.Parse(d)
			if err != nil || du.Scheme != u.Scheme || du.Host != u.Host || du.RawQuery != "" || du.Fragment != "" {
				t.Fatalf("derived URL %q leaves the issuer %q", d, s)
			}
		}
	})
}
