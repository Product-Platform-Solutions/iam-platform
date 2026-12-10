package keys

import (
	"context"
	"testing"
	"time"

	"github.com/Product-Platform-Solutions/iam-platform/apps/identity-core/oidc/jose"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock                   { return &clock{t: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)} }
func ids(ks []Key) (out []string) {
	for _, k := range ks {
		out = append(out, k.ID)
	}
	return out
}

func clocked(t testing.TB, store Store, k []byte, c *clock) *Manager {
	t.Helper()
	s, _ := NewSealer(k)
	m, err := NewManager(Options{Store: store, Sealer: s, Alg: jose.ES256, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	return m
}

// Sub-task #122: verification across a rotation, and both acceptance
// criteria of story #119.
func TestVerificationAcrossRotation(t *testing.T) {
	ctx := context.Background()
	c := newClock()
	pol, err := Rotation{After: 30 * 24 * time.Hour, Overlap: 24 * time.Hour}.WithDefaults()
	if err != nil {
		t.Fatal(err)
	}
	store, key := NewMemory(), kek(t)
	m := clocked(t, store, key, c)
	old, _ := m.Signing()
	oldTok, _ := m.Sign("JWT", []byte(`{"n":1}`))

	// Not due yet: nothing happens.
	c.advance(29 * 24 * time.Hour)
	if rotated, pruned, err := m.Tick(ctx, pol); err != nil || rotated || len(pruned) != 0 {
		t.Fatalf("early tick: %v %v %v", rotated, pruned, err)
	}
	// Due: rotate.
	c.advance(24 * time.Hour)
	if rotated, _, err := m.Tick(ctx, pol); err != nil || !rotated {
		t.Fatalf("rotation did not happen: %v", err)
	}
	cur, _ := m.Signing()
	if cur.ID == old.ID {
		t.Fatal("signing key did not change")
	}
	newTok, _ := m.Sign("JWT", []byte(`{"n":2}`))
	if h, _, _ := m.Verify(newTok); h.Kid != cur.ID {
		t.Fatalf("new tokens are signed with %s", h.Kid)
	}
	// Criterion 1: during the overlap the old key still verifies and is
	// still listed (JWKS lists Keys()).
	c.advance(23 * time.Hour)
	if _, _, err := m.Tick(ctx, pol); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Verify(oldTok); err != nil {
		t.Fatalf("old token during overlap: %v", err)
	}
	if got := ids(m.Keys()); len(got) != 2 || got[0] != cur.ID || got[1] != old.ID {
		t.Fatalf("keys during overlap %v", got)
	}
	// A restart during the overlap keeps the retired key and the order.
	m2 := clocked(t, store, key, c)
	if got := ids(m2.Keys()); len(got) != 2 || got[0] != cur.ID {
		t.Fatalf("after restart %v", got)
	}
	if s, _ := m2.Signing(); s.ID != cur.ID {
		t.Fatal("restart picked the retired key to sign")
	}
	// Criterion 2: after the overlap the old key is removed.
	c.advance(time.Hour)
	_, pruned, err := m.Tick(ctx, pol)
	if err != nil || len(pruned) != 1 || pruned[0] != old.ID {
		t.Fatalf("prune: %v %v", pruned, err)
	}
	if got := ids(m.Keys()); len(got) != 1 || got[0] != cur.ID {
		t.Fatalf("keys after overlap %v", got)
	}
	if _, _, err := m.Verify(oldTok); err == nil {
		t.Fatal("token signed by a removed key still verifies")
	}
	if recs, _ := store.List(ctx); len(recs) != 1 || recs[0].ID != cur.ID {
		t.Fatalf("store still holds %d records", len(recs))
	}
}

func TestRotationPolicy(t *testing.T) {
	if r, err := (Rotation{}).WithDefaults(); err != nil || r.After != 720*time.Hour || r.Overlap != 24*time.Hour || r.Check != time.Hour {
		t.Fatalf("defaults %+v %v", r, err)
	}
	for name, r := range map[string]Rotation{
		"overlap below minimum":     {Overlap: 30 * time.Minute},
		"period not > overlap":      {After: 24 * time.Hour, Overlap: 24 * time.Hour},
		"check longer than overlap": {Overlap: 2 * time.Hour, Check: 3 * time.Hour},
		"negative check":            {Check: -time.Second},
	} {
		if _, err := r.WithDefaults(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPruneNeverRemovesSigningKey(t *testing.T) {
	c := newClock()
	m := clocked(t, NewMemory(), kek(t), c)
	c.advance(1000 * time.Hour)
	if pruned, _ := m.Prune(context.Background(), time.Hour); len(pruned) != 0 {
		t.Fatalf("pruned %v", pruned)
	}
	if _, err := m.Signing(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStopsWithContext(t *testing.T) {
	c := newClock()
	m := clocked(t, NewMemory(), kek(t), c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx, Rotation{After: 2 * time.Hour, Overlap: time.Hour, Check: time.Millisecond}, discard())
		close(done)
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
}

// Any sequence of clock moves, ticks, rotations and prunes keeps the
// invariants: exactly one signing key, it is first, key IDs are unique, and
// no retired key inside its overlap window is gone.
func FuzzRotationSequence(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 0, 0, 1})
	f.Add([]byte{2, 2, 2, 3, 3})
	key := make([]byte, 32)
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 24 {
			ops = ops[:24]
		}
		ctx := context.Background()
		c := newClock()
		m := clocked(t, NewMemory(), key, c)
		pol := Rotation{After: 48 * time.Hour, Overlap: 6 * time.Hour, Check: time.Hour}
		retired := map[string]time.Time{}
		for _, op := range ops {
			switch op % 4 {
			case 0:
				c.advance(time.Duration(op) * time.Hour / 4)
			case 1:
				prev, _ := m.Signing()
				if _, _, err := m.Tick(ctx, pol); err != nil {
					t.Fatal(err)
				}
				if cur, _ := m.Signing(); cur.ID != prev.ID {
					retired[prev.ID] = c.now()
				}
			case 2:
				prev, _ := m.Signing()
				if _, err := m.Rotate(ctx); err != nil {
					t.Fatal(err)
				}
				retired[prev.ID] = c.now()
			case 3:
				if _, err := m.Prune(ctx, pol.Overlap); err != nil {
					t.Fatal(err)
				}
			}
			ks := m.Keys()
			if len(ks) == 0 || !ks[0].Retired.IsZero() {
				t.Fatal("no signing key first")
			}
			seen := map[string]bool{}
			for i, k := range ks {
				if seen[k.ID] {
					t.Fatalf("duplicate key %s", k.ID)
				}
				seen[k.ID] = true
				if i > 0 && k.Retired.IsZero() {
					t.Fatal("two signing keys")
				}
			}
			for id, at := range retired {
				if c.now().Sub(at) < pol.Overlap && !seen[id] {
					t.Fatalf("key %s removed inside its overlap", id)
				}
			}
		}
	})
}
