package oidc

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// RefreshTokenTTL is the longest a refresh-token family lives, however
// often it is used. Its session ending ends it sooner (sub-task #148).
const RefreshTokenTTL = 12 * time.Hour

// Family is one chain of refresh tokens: everything issued from one
// authorization code (the family ID is the code's grant ID).
type Family struct {
	ID        string
	ClientID  string
	Sub       string
	Scopes    []string
	SessionID string
	AuthTime  time.Time
	Expires   time.Time
	current   string // lookupKey of the only token that may be used now
}

type refreshEntry struct{ familyID string }

var (
	errRefreshUnknown    = errors.New("unknown refresh token")
	errRefreshSuperseded = errors.New("refresh token already used")
	errRefreshRevoked    = errors.New("refresh token family revoked or expired")
	errRefreshClient     = errors.New("refresh token issued to another client")
	errRefreshScope      = errors.New("scope broader than the grant")
)

// NewFamily starts a family and returns its first refresh token. Tokens
// are stored only as SHA-256 hashes (sub-task #146).
func (s *Store) NewFamily(f Family) string {
	tok := newSecret()
	f.current = lookupKey(tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.families[f.ID] = &f
	s.refresh[f.current] = refreshEntry{familyID: f.ID}
	return tok
}

// UseRefresh rotates a refresh token (sub-task #147): the presented token
// must be the family's current one and belong to clientID; it is replaced
// by a new token, which is returned with the family. If narrower is
// non-nil every scope in it must be in the family, or nothing changes.
func (s *Store) UseRefresh(tok, clientID string, narrower []string, now time.Time) (Family, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := lookupKey(tok)
	e, ok := s.refresh[k]
	if !ok {
		return Family{}, "", errRefreshUnknown
	}
	f, ok := s.families[e.familyID]
	if !ok {
		return Family{}, "", errRefreshRevoked
	}
	if _, revoked := s.revoked[f.ID]; revoked || !now.Before(f.Expires) {
		return Family{}, "", errRefreshRevoked
	}
	// Bound to its session: refreshing is activity, and an ended or
	// timed-out session takes the family with it.
	if _, ok := s.touchLocked(f.SessionID, now); !ok {
		s.revoked[f.ID] = now
		return Family{}, "", errRefreshRevoked
	}
	if f.current != k {
		// Reuse of a rotated-out token: either the client or an attacker
		// holds a stolen copy. Revoke the whole family, so the newer token
		// stops working too (RFC 9700 4.14.2; sub-task #151). This is
		// checked before the client, since any replay is the signal.
		s.revoked[f.ID] = now
		return Family{}, "", errRefreshSuperseded
	}
	if f.ClientID != clientID {
		return Family{}, "", errRefreshClient
	}
	for _, sc := range narrower {
		if !slices.Contains(f.Scopes, sc) {
			return Family{}, "", errRefreshScope
		}
	}
	next := newSecret()
	f.current = lookupKey(next)
	s.refresh[f.current] = refreshEntry{familyID: f.ID}
	return *f, next, nil
}

// refreshGrant is the refresh_token grant (RFC 6749 6, OIDC Core 12).
func (p *Provider) refreshGrant(client Client, form map[string][]string) (TokenResponse, *tokenError) {
	tok := first(form, "refresh_token")
	if tok == "" {
		return TokenResponse{}, badRequest("invalid_request", "refresh_token is required")
	}
	// A narrower scope may be asked for; anything outside the grant is
	// refused (RFC 6749 6) without using the token up.
	var want []string
	if sc, ok := form["scope"]; ok {
		want = strings.Fields(sc[0])
		if len(want) == 0 {
			return TokenResponse{}, badRequest("invalid_scope", "scope is empty")
		}
	}
	now := p.now()
	fam, next, err := p.store.UseRefresh(tok, client.ID, want, now)
	switch {
	case errors.Is(err, errRefreshScope):
		return TokenResponse{}, badRequest("invalid_scope", "scope is broader than the original grant")
	case err != nil:
		return TokenResponse{}, badRequest("invalid_grant", "the refresh token is invalid, expired, revoked or already used")
	}
	scopes := fam.Scopes
	if want != nil {
		scopes = want
	}
	res, terr := p.issueTokens(client, fam.Sub, scopes, "", fam.SessionID, fam.ID, fam.AuthTime, now)
	if terr != nil {
		return TokenResponse{}, terr
	}
	if !slices.Contains(scopes, "openid") {
		res.IDToken = "" // OIDC Core 12.2: an ID token only for openid
	}
	res.RefreshToken = next
	return res, nil
}
