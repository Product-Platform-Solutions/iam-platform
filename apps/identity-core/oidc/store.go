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

// SessionPolicy is how long sessions last (story #161).
type SessionPolicy struct {
	// Idle ends a session after this long without activity (signing in,
	// reusing the session at the authorization endpoint, or refreshing).
	Idle time.Duration
	// Max ends a session this long after sign-in, however active.
	Max time.Duration
}

// DefaultSessionPolicy matches Keycloak's defaults: 30 minutes idle, 10 hours
// absolute.
var DefaultSessionPolicy = SessionPolicy{Idle: 30 * time.Minute, Max: 10 * time.Hour}

// Store keeps the provider's short-lived state. P1 is in memory (ADR 0004).
// Sessions are kept server side (sub-task #162); the browser holds only a
// random cookie value.
type Store struct {
	Policy   SessionPolicy
	mu       sync.Mutex
	pending  map[string]*PendingLogin
	sessions map[string]*Session
	codes    map[string]*AuthCode
	used     map[string]usedCode  // taken codes, kept until they would have expired
	revoked  map[string]time.Time // grant ID -> when it was revoked
	families map[string]*Family   // family ID (= grant ID) -> family
	refresh  map[string]refreshEntry
	// endedSIDs remembers ended sessions until their tokens have expired.
	endedSIDs map[string]time.Time
	sids      map[string]string // sid claim -> session store key
	confirms  map[string]logoutConfirm
}

type logoutConfirm struct {
	sessionID string
	expires   time.Time
}

type usedCode struct {
	grantID string
	expires time.Time
}

// NewStore returns an empty in-memory store.
func NewStore() *Store {
	return &Store{Policy: DefaultSessionPolicy, pending: map[string]*PendingLogin{}, sessions: map[string]*Session{}, codes: map[string]*AuthCode{}, used: map[string]usedCode{}, revoked: map[string]time.Time{}, families: map[string]*Family{}, refresh: map[string]refreshEntry{}, endedSIDs: map[string]time.Time{}, sids: map[string]string{}, confirms: map[string]logoutConfirm{}}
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
	s.sids[sessionSID(sess.ID)] = sess.ID
	return v, sess
}

// SessionByCookie returns the live session for a cookie value and records
// the activity.
func (s *Store) SessionByCookie(v string, now time.Time) (Session, bool) {
	if v == "" {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.touchLocked(lookupKey(v), now)
}

// touchLocked enforces the timeouts (sub-task #163): an expired session is
// deleted, a live one has its activity recorded.
func (s *Store) touchLocked(id string, now time.Time) (Session, bool) {
	sess, ok := s.sessions[id]
	if !ok {
		return Session{}, false
	}
	if s.expiredLocked(sess, now) {
		s.endLocked(id, now)
		return Session{}, false
	}
	sess.LastSeen = now
	return *sess, true
}

func (s *Store) expiredLocked(sess *Session, now time.Time) bool {
	return !now.Before(sess.LastSeen.Add(s.Policy.Idle)) || !now.Before(sess.Created.Add(s.Policy.Max))
}

// endLocked deletes a session and revokes every grant issued in it, so its
// refresh and access tokens stop working (sub-task #164).
func (s *Store) endLocked(id string, now time.Time) {
	delete(s.sessions, id)
	for fid, f := range s.families {
		if f.SessionID == id {
			s.revoked[fid] = now
		}
	}
	sid := sessionSID(id)
	delete(s.sids, sid)
	s.endedSIDs[sid] = now
}

// SessionEnded reports whether the session behind a token's sid claim has
// ended, by timeout or logout.
func (s *Store) SessionEnded(sid string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ended := s.endedSIDs[sid]; ended {
		return true
	}
	id, ok := s.sids[sid]
	if !ok {
		return true // unknown: never existed or already swept
	}
	if s.expiredLocked(s.sessions[id], now) {
		s.endLocked(id, now)
		return true
	}
	return false
}

// EndSession ends a session by its store key.
func (s *Store) EndSession(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; ok {
		s.endLocked(id, now)
	}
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
	for id, sess := range s.sessions {
		if s.expiredLocked(sess, now) {
			s.endLocked(id, now)
		}
	}
	for k, c := range s.confirms {
		if !now.Before(c.expires) {
			delete(s.confirms, k)
		}
	}
	for sid, at := range s.endedSIDs {
		if now.After(at.Add(RefreshTokenTTL)) {
			delete(s.endedSIDs, sid)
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

// EndSessionBySID ends the session a sid claim names, if it is still live.
func (s *Store) EndSessionBySID(sid string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.sids[sid]; ok {
		s.endLocked(id, now)
	}
}

// NewLogoutConfirm returns a single-use value for the sign-out
// confirmation form, bound to one session.
func (s *Store) NewLogoutConfirm(sessionID string, expires time.Time) string {
	v := newSecret()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.confirms[lookupKey(v)] = logoutConfirm{sessionID: sessionID, expires: expires}
	return v
}

// TakeLogoutConfirm uses up a confirmation value; it is valid only for the
// session it was made for, once, before it expires.
func (s *Store) TakeLogoutConfirm(v, sessionID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := lookupKey(v)
	c, ok := s.confirms[k]
	delete(s.confirms, k)
	return ok && c.sessionID == sessionID && now.Before(c.expires)
}
