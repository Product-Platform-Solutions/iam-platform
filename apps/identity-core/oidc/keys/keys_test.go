package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"log/slog"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
)

func kek(t testing.TB) []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func manager(t testing.TB, store Store, k []byte, alg jose.Alg) *Manager {
	t.Helper()
	s, err := NewSealer(k)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(Options{Store: store, Sealer: s, Alg: alg})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Acceptance criterion 1: on first start a signing key is generated with a
// key ID, and it is the RFC 7638 thumbprint.
func TestFirstStartGeneratesKey(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []jose.Alg{jose.RS256, jose.ES256} {
		store := NewMemory()
		m := manager(t, store, kek(t), alg)
		if _, err := m.Signing(); err == nil {
			t.Fatal("signing key before Ensure")
		}
		if err := m.Ensure(ctx); err != nil {
			t.Fatal(err)
		}
		k, err := m.Signing()
		if err != nil {
			t.Fatal(err)
		}
		tp, _ := jose.Thumbprint(k.Signer.Public())
		if k.ID == "" || k.ID != tp || k.Alg != alg {
			t.Fatalf("key %s alg %s, thumbprint %s", k.ID, k.Alg, tp)
		}
		if rk, ok := k.Signer.Public().(*rsa.PublicKey); ok && rk.N.BitLen() != RSABits {
			t.Errorf("RSA key is %d bits", rk.N.BitLen())
		}
		// Ensure again: no second key.
		if err := m.Ensure(ctx); err != nil || len(m.Keys()) != 1 {
			t.Fatalf("second Ensure made %d keys (%v)", len(m.Keys()), err)
		}
		tok, err := m.Sign("JWT", []byte(`{"sub":"u"}`))
		if err != nil {
			t.Fatal(err)
		}
		if h, p, err := m.Verify(tok); err != nil || h.Kid != k.ID || string(p) != `{"sub":"u"}` {
			t.Fatalf("verify: %v %+v", err, h)
		}
	}
}

// Acceptance criterion 2: what the store holds is encrypted.
func TestPrivateKeysEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	store := NewMemory()
	m := manager(t, store, kek(t), jose.RS256)
	if err := m.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	k, _ := m.Signing()
	der, _ := x509.MarshalPKCS8PrivateKey(k.Signer)
	d := k.Signer.(*rsa.PrivateKey).D.Bytes()
	recs, _ := store.List(ctx)
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	for _, needle := range [][]byte{der, d, der[:64], d[:32]} {
		if bytes.Contains(recs[0].Sealed, needle) {
			t.Fatal("stored record contains private key material in plain text")
		}
	}
	if _, err := x509.ParsePKCS8PrivateKey(recs[0].Sealed); err == nil {
		t.Fatal("stored record parses as a private key")
	}
}

func TestReloadFromStore(t *testing.T) {
	ctx := context.Background()
	store, key := NewMemory(), kek(t)
	m1 := manager(t, store, key, jose.RS256)
	_ = m1.Ensure(ctx)
	tok, _ := m1.Sign("JWT", []byte("{}"))
	k1, _ := m1.Signing()

	m2 := manager(t, store, key, jose.RS256) // a restart with the same KEK
	if err := m2.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	k2, _ := m2.Signing()
	if k1.ID != k2.ID || len(m2.Keys()) != 1 {
		t.Fatalf("reload changed the key: %s -> %s", k1.ID, k2.ID)
	}
	if _, _, err := m2.Verify(tok); err != nil {
		t.Fatalf("token from before the restart: %v", err)
	}
}

func TestWrongKEKOrTamperedRecordFails(t *testing.T) {
	ctx := context.Background()
	store := NewMemory()
	_ = manager(t, store, kek(t), jose.RS256).Ensure(ctx)
	if err := manager(t, store, kek(t), jose.RS256).Ensure(ctx); err == nil {
		t.Fatal("opened with the wrong key-encryption key")
	}

	key := kek(t)
	s, _ := NewSealer(key)
	priv, _ := Generate(jose.ES256)
	id, _ := jose.Thumbprint(priv.Public())
	sealed, _ := s.Seal(id, jose.ES256, priv)
	if _, err := s.Open(Record{ID: id, Alg: jose.ES256, Sealed: sealed}); err != nil {
		t.Fatal(err)
	}
	other, _ := Generate(jose.ES256)
	otherID, _ := jose.Thumbprint(other.Public())
	flipped := append([]byte(nil), sealed...)
	flipped[len(flipped)-1] ^= 1
	for name, r := range map[string]Record{
		"flipped bit":         {ID: id, Alg: jose.ES256, Sealed: flipped},
		"moved to another ID": {ID: otherID, Alg: jose.ES256, Sealed: sealed},
		"alg relabelled":      {ID: id, Alg: jose.RS256, Sealed: sealed},
		"truncated":           {ID: id, Alg: jose.ES256, Sealed: sealed[:10]},
		"empty":               {ID: id, Alg: jose.ES256},
	} {
		if _, err := s.Open(r); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// A record whose ID does not match the key inside, even when sealed
	// with that ID, is refused.
	lie, _ := s.Seal(otherID, jose.ES256, priv)
	if _, err := s.Open(Record{ID: otherID, Alg: jose.ES256, Sealed: lie}); err == nil {
		t.Error("record with a key ID that is not its thumbprint opened")
	}
}

func TestParseKEK(t *testing.T) {
	raw := kek(t)
	for _, s := range []string{base64.StdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw)} {
		if b, err := ParseKEK(s); err != nil || !bytes.Equal(b, raw) {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(raw[:16]), base64.StdEncoding.EncodeToString(append(raw, 1))} {
		if _, err := ParseKEK(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	if _, err := NewSealer(raw[:16]); err == nil {
		t.Error("16-byte KEK accepted")
	}
}

func TestManagerOptions(t *testing.T) {
	if _, err := NewManager(Options{}); err == nil {
		t.Error("no store or sealer accepted")
	}
	if _, err := Generate("HS256"); err == nil {
		t.Error("generated an HS256 key")
	}
	if err := NewMemory().Put(context.Background(), Record{}); err == nil {
		t.Error("empty record stored")
	}
	fixed := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	s, _ := NewSealer(kek(t))
	m, _ := NewManager(Options{Store: NewMemory(), Sealer: s, Alg: jose.ES256, Now: func() time.Time { return fixed }})
	_ = m.Ensure(context.Background())
	if k, _ := m.Signing(); !k.Created.Equal(fixed) {
		t.Errorf("created %v", k.Created)
	}
}

// No input opens without the key-encryption key, and Open never panics.
func FuzzSealerOpen(f *testing.F) {
	s, _ := NewSealer(bytes.Repeat([]byte{7}, 32))
	priv, _ := Generate(jose.ES256)
	id, _ := jose.Thumbprint(priv.Public())
	sealed, _ := s.Seal(id, jose.ES256, priv)
	f.Add(id, sealed)
	f.Add("", []byte{})
	f.Fuzz(func(t *testing.T, id string, sealed []byte) {
		other, _ := NewSealer(bytes.Repeat([]byte{8}, 32))
		if _, err := other.Open(Record{ID: id, Alg: jose.ES256, Sealed: sealed}); err == nil {
			t.Fatal("opened with the wrong key-encryption key")
		}
		_, _ = s.Open(Record{ID: id, Alg: jose.ES256, Sealed: sealed})
	})
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }
