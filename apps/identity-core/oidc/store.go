package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// newSecret returns 32 random bytes, base64url: codes, session IDs, handles.
func newSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// lookupKey is how secrets are keyed in the store: by their SHA-256, so a
// dump of the store holds nothing a browser or client could present.
func lookupKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// PendingLogin is an authorization request waiting for the user to sign in.
type PendingLogin struct {
	Req      AuthRequest
	Binding  string // lookupKey of the browser's pending-login cookie
	Attempts int
	Expires  time.Time
}

// Session is a signed-in browser.
type Session struct {
	ID       string // lookupKey of the cookie value; also the sid claim source
	Sub      string
	AuthTime time.Time
	Created  time.Time
	LastSeen time.Time
}

// AuthCode is an issued authorization code (sub-task #134).
type AuthCode struct {
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Scopes        []string
	Nonce         string
	Sub           string
	SessionID     string
	AuthTime      time.Time
	Expires       time.Time
	// GrantID names everything issued from this code; a replayed code
	// revokes it (RFC 6749 4.1.2), and refresh-token families reuse it.
	GrantID string
}

// Store keeps the provider's short-lived state. P1 is in memory (ADR 0004).
type Store struct {
	mu       sync.Mutex
	pending  map[string]*PendingLogin
	sessions map[string]*Session
	codes    map[string]*AuthCode
	used     map[string]usedCode  // taken codes, kept until they would have expired
	revoked  map[string]time.Time // grant ID -> when it was revoked
	families map[string]*Family   // family ID (= grant ID) -> family
	refresh  map[string]refreshEntry
}

type usedCode struct {
	grantID string
	expires time.Time
}

// NewStore returns an empty in-memory store.
func NewStore() *Store {
	return &Store{pending: map[string]*PendingLogin{}, sessions: map[string]*Session{}, codes: map[string]*AuthCode{}, used: map[string]usedCode{}, revoked: map[string]time.Time{}, families: map[string]*Family{}, refresh: map[string]refreshEntry{}}
}

// PutPending stores a pending login and returns its handle.
func (s *Store) PutPending(p PendingLogin) string {
	h := newSecret()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[lookupKey(h)] = &p
	return h
}

// Pending returns a pending login that has not expired; fn may update it
// under the lock.
func (s *Store) Pending(handle string, now time.Time, fn func(*PendingLogin)) (PendingLogin, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := lookupKey(handle)
	p, ok := s.pending[k]
	if !ok || !now.Before(p.Expires) {
		delete(s.pending, k)
		return PendingLogin{}, false
	}
	if fn != nil {
		fn(p)
	}
	return *p, true
}

// DeletePending removes a pending login.
func (s *Store) DeletePending(handle string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, lookupKey(handle))
}

// NewSession creates a session and returns the cookie value.
func (s *Store) NewSession(sub string, now time.Time) (string, Session) {
	v := newSecret()
	sess := Session{ID: lookupKey(v), Sub: sub, AuthTime: now, Created: now, LastSeen: now}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = &sess
	return v, sess
}

// SessionByCookie returns the session for a cookie value.
func (s *Store) SessionByCookie(v string) (Session, bool) {
	if v == "" {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[lookupKey(v)]
	if !ok {
		return Session{}, false
	}
	return *sess, true
}

// PutCode stores a code record and returns the code.
func (s *Store) PutCode(c AuthCode) string {
	code := newSecret()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[lookupKey(code)] = &c
	return code
}

// TakeCode removes and returns a code: a code can be taken once
// (RFC 6749 4.1.2). Expired codes are not returned. Taking a code that was
// already taken revokes the grant it started, so tokens issued from it stop
// working.
func (s *Store) TakeCode(code string, now time.Time) (AuthCode, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := lookupKey(code)
	c, ok := s.codes[k]
	delete(s.codes, k)
	if !ok {
		if u, replay := s.used[k]; replay && u.grantID != "" {
			s.revoked[u.grantID] = now
		}
		return AuthCode{}, false
	}
	s.used[k] = usedCode{grantID: c.GrantID, expires: c.Expires}
	if !now.Before(c.Expires) {
		return AuthCode{}, false
	}
	return *c, true
}

// RevokeGrant marks a grant revoked.
func (s *Store) RevokeGrant(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[id] = now
}

// GrantRevoked reports whether a grant was revoked.
func (s *Store) GrantRevoked(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.revoked[id]
	return ok
}

// Sweep drops expired pending logins and codes.
func (s *Store) Sweep(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, p := range s.pending {
		if !now.Before(p.Expires) {
			delete(s.pending, k)
		}
	}
	for k, c := range s.codes {
		if !now.Before(c.Expires) {
			delete(s.codes, k)
		}
	}
	for id, f := range s.families {
		if !now.Before(f.Expires) {
			delete(s.families, id)
		}
	}
	for k, e := range s.refresh {
		if _, ok := s.families[e.familyID]; !ok {
			delete(s.refresh, k)
		}
	}
	for k, u := range s.used {
		// Keep tombstones past expiry long enough to catch a late replay.
		if now.After(u.expires.Add(10 * time.Minute)) {
			delete(s.used, k)
		}
	}
}
