package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/keys"
)

// JWKSMaxAge is how long clients may cache the JWK Set. Key rotation
// (story #119) keeps a retired key published for longer than this, so a
// client with a cached set never meets a kid it cannot find for long.
const JWKSMaxAge = 300 // seconds

// PublicKeySet returns every loaded key, signing key first, as a JWK Set.
// Retired keys stay in it until rotation removes them.
func PublicKeySet(m *keys.Manager) (jose.JWKSet, error) {
	set := jose.JWKSet{Keys: []jose.JWK{}}
	for _, k := range m.Keys() {
		jwk, err := jose.PublicJWK(k.Signer.Public(), k.Alg, k.ID)
		if err != nil {
			return jose.JWKSet{}, err
		}
		set.Keys = append(set.Keys, jwk)
	}
	return set, nil
}

// jwks serves the JWK Set (OIDC Core 10.1, RFC 7517 5). It is public and
// cacheable; a strong ETag lets clients revalidate cheaply.
func (p *Provider) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := PublicKeySet(p.cfg.Keys)
	if err != nil {
		http.Error(w, "key set unavailable", http.StatusInternalServerError)
		return
	}
	body, err := json.Marshal(set)
	if err != nil {
		http.Error(w, "key set unavailable", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`
	h := w.Header()
	h.Set("Cache-Control", "public, max-age="+strconv.Itoa(JWKSMaxAge))
	h.Set("ETag", etag)
	h.Set("Access-Control-Allow-Origin", "*")
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func etagMatches(header, etag string) bool {
	for _, v := range strings.Split(header, ",") {
		v = strings.TrimSpace(v)
		if v == "*" || strings.TrimPrefix(v, "W/") == etag {
			return true
		}
	}
	return false
}
