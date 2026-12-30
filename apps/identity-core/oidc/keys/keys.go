// Package keys owns the provider's signing keys: it generates them, keeps
// the private halves encrypted at rest, gives each a stable key ID and, from
// story #119 on, rotates them.
package keys

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
)

// RSABits is the size of generated RS256 keys.
const RSABits = 2048

// Record is a key as the store keeps it. The private key exists only as
// Sealed: PKCS#8 DER encrypted with AES-256-GCM under the key-encryption key.
type Record struct {
	ID      string // RFC 7638 thumbprint of the public key
	Alg     jose.Alg
	Created time.Time
	// Retired is set when a newer key takes over signing (story #119); the
	// key is still published until it is deleted.
	Retired time.Time
	Sealed  []byte // nonce || ciphertext || tag
}

// Store keeps key records. P1 uses Memory (ADR 0004); a persistent store
// comes with P3.
type Store interface {
	List(ctx context.Context) ([]Record, error)
	Put(ctx context.Context, r Record) error
	Delete(ctx context.Context, id string) error
}

// Sealer encrypts private keys at rest with AES-256-GCM. The record's key ID
// and algorithm are bound in as additional data, so a ciphertext cannot be
// moved to another record.
type Sealer struct{ aead cipher.AEAD }

// NewSealer takes a 32-byte key-encryption key.
func NewSealer(kek []byte) (*Sealer, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("keys: key-encryption key must be 32 bytes, not %d", len(kek))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// ParseKEK decodes a base64 (standard or URL alphabet, padded or not)
// 32-byte key-encryption key, as KEY_ENCRYPTION_KEY carries it.
func ParseKEK(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != 32 {
				return nil, fmt.Errorf("keys: key-encryption key decodes to %d bytes, not 32", len(b))
			}
			return b, nil
		}
	}
	return nil, errors.New("keys: key-encryption key is not base64")
}

func aad(id string, alg jose.Alg) []byte {
	return []byte("identity-core signing key v1|" + string(alg) + "|" + id)
}

// Seal encrypts a private key for the record id/alg.
func (s *Sealer) Seal(id string, alg jose.Alg, priv crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := s.aead.Seal(nonce, nonce, der, aad(id, alg))
	clear(der)
	return out, nil
}

// Open decrypts a record's private key and checks it matches the record.
func (s *Sealer) Open(r Record) (crypto.Signer, error) {
	n := s.aead.NonceSize()
	if len(r.Sealed) < n+s.aead.Overhead() {
		return nil, errors.New("keys: sealed key is too short")
	}
	der, err := s.aead.Open(nil, r.Sealed[:n], r.Sealed[n:], aad(r.ID, r.Alg))
	if err != nil {
		return nil, errors.New("keys: sealed key does not decrypt (wrong key-encryption key or tampered record)")
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("keys: %T is not a signer", k)
	}
	if id, err := jose.Thumbprint(signer.Public()); err != nil || id != r.ID {
		return nil, errors.New("keys: decrypted key does not match its key ID")
	}
	return signer, nil
}

// Generate makes a new private key for alg.
func Generate(alg jose.Alg) (crypto.Signer, error) {
	switch alg {
	case jose.RS256:
		return rsa.GenerateKey(rand.Reader, RSABits)
	case jose.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, fmt.Errorf("keys: cannot generate a key for %q", alg)
	}
}

// Key is an opened signing key.
type Key struct {
	ID      string
	Alg     jose.Alg
	Created time.Time
	Retired time.Time
	Signer  crypto.Signer
}

// Manager holds the opened keys in memory and the sealed ones in the store.
type Manager struct {
	store  Store
	sealer *Sealer
	alg    jose.Alg
	now    func() time.Time

	mu   sync.RWMutex
	keys []Key // newest first; keys[0] signs
}

// Options configure a Manager.
type Options struct {
	Store  Store
	Sealer *Sealer
	// Alg of generated keys; default RS256 (the OIDC mandatory algorithm).
	Alg jose.Alg
	Now func() time.Time
}

// NewManager builds a Manager. Call Ensure before using it.
func NewManager(o Options) (*Manager, error) {
	if o.Store == nil || o.Sealer == nil {
		return nil, errors.New("keys: a Store and a Sealer are required")
	}
	if o.Alg == "" {
		o.Alg = jose.RS256
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Manager{store: o.Store, sealer: o.Sealer, alg: o.Alg, now: o.Now}, nil
}

// Ensure loads every stored key and, if none can sign, generates one
// (first start).
func (m *Manager) Ensure(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadLocked(ctx); err != nil {
		return err
	}
	if len(m.keys) > 0 && m.keys[0].Retired.IsZero() {
		return nil
	}
	_, err := m.addLocked(ctx)
	return err
}

func (m *Manager) loadLocked(ctx context.Context) error {
	recs, err := m.store.List(ctx)
	if err != nil {
		return err
	}
	keys := make([]Key, 0, len(recs))
	for _, r := range recs {
		s, err := m.sealer.Open(r)
		if err != nil {
			return fmt.Errorf("key %s: %w", r.ID, err)
		}
		keys = append(keys, Key{ID: r.ID, Alg: r.Alg, Created: r.Created, Retired: r.Retired, Signer: s})
	}
	sort.SliceStable(keys, func(i, j int) bool {
		// signing key first: not retired, then newest
		if keys[i].Retired.IsZero() != keys[j].Retired.IsZero() {
			return keys[i].Retired.IsZero()
		}
		return keys[i].Created.After(keys[j].Created)
	})
	m.keys = keys
	return nil
}

// addLocked generates, seals and stores a new signing key.
func (m *Manager) addLocked(ctx context.Context) (Key, error) {
	priv, err := Generate(m.alg)
	if err != nil {
		return Key{}, err
	}
	id, err := jose.Thumbprint(priv.Public())
	if err != nil {
		return Key{}, err
	}
	sealed, err := m.sealer.Seal(id, m.alg, priv)
	if err != nil {
		return Key{}, err
	}
	rec := Record{ID: id, Alg: m.alg, Created: m.now().UTC(), Sealed: sealed}
	if err := m.store.Put(ctx, rec); err != nil {
		return Key{}, err
	}
	k := Key{ID: id, Alg: m.alg, Created: rec.Created, Signer: priv}
	m.keys = append([]Key{k}, m.keys...)
	return k, nil
}

// Signing returns the key that signs new tokens.
func (m *Manager) Signing() (Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.keys) == 0 || !m.keys[0].Retired.IsZero() {
		return Key{}, errors.New("keys: no signing key; call Ensure")
	}
	return m.keys[0], nil
}

// Keys returns every loaded key, signing key first.
func (m *Manager) Keys() []Key {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Key(nil), m.keys...)
}

// Sign signs payload with the current signing key.
func (m *Manager) Sign(typ string, payload []byte) (string, error) {
	k, err := m.Signing()
	if err != nil {
		return "", err
	}
	return jose.Sign(k.Signer, k.Alg, k.ID, typ, payload)
}

// Verify checks a token signed by one of the loaded keys, chosen by kid.
func (m *Manager) Verify(token string) (jose.Header, []byte, error) {
	keys := m.Keys()
	algs := make([]jose.Alg, 0, 2)
	for _, k := range keys {
		if !containsAlg(algs, k.Alg) {
			algs = append(algs, k.Alg)
		}
	}
	return jose.Verify(token, algs, func(h jose.Header) (crypto.PublicKey, error) {
		for _, k := range keys {
			if k.ID == h.Kid && k.Alg == h.Alg {
				return k.Signer.Public(), nil
			}
		}
		return nil, errors.New("unknown key ID")
	})
}

func containsAlg(algs []jose.Alg, a jose.Alg) bool {
	for _, x := range algs {
		if x == a {
			return true
		}
	}
	return false
}

// Memory is an in-memory Store. It keeps only what it is given: sealed keys.
type Memory struct {
	mu   sync.Mutex
	recs map[string]Record
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{recs: map[string]Record{}} }

// List returns copies of every record.
func (s *Memory) List(context.Context) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.recs))
	for _, r := range s.recs {
		r.Sealed = append([]byte(nil), r.Sealed...)
		out = append(out, r)
	}
	return out, nil
}

// Put stores or replaces a record.
func (s *Memory) Put(_ context.Context, r Record) error {
	if r.ID == "" || len(r.Sealed) == 0 {
		return errors.New("keys: record needs an ID and a sealed key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Sealed = append([]byte(nil), r.Sealed...)
	s.recs[r.ID] = r
	return nil
}

// Delete removes a record; deleting a missing one is not an error.
func (s *Memory) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.recs, id)
	return nil
}
