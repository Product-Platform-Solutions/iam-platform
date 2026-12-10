package keys

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Rotate generates a new signing key and retires the current one. The
// retired key stays loaded and published until Prune removes it, so tokens
// it signed keep verifying during the overlap window.
func (m *Manager) Rotate(ctx context.Context) (Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	for i := range m.keys {
		if m.keys[i].Retired.IsZero() {
			rec, err := m.recordLocked(m.keys[i], now)
			if err != nil {
				return Key{}, err
			}
			if err := m.store.Put(ctx, rec); err != nil {
				return Key{}, err
			}
			m.keys[i].Retired = now
		}
	}
	return m.addLocked(ctx)
}

// recordLocked rebuilds a key's stored record with a retirement time.
func (m *Manager) recordLocked(k Key, retired time.Time) (Record, error) {
	sealed, err := m.sealer.Seal(k.ID, k.Alg, k.Signer)
	if err != nil {
		return Record{}, err
	}
	return Record{ID: k.ID, Alg: k.Alg, Created: k.Created, Retired: retired, Sealed: sealed}, nil
}

// Prune deletes keys retired more than overlap ago and returns their IDs.
// The signing key is never pruned.
func (m *Manager) Prune(ctx context.Context, overlap time.Duration) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := m.now().Add(-overlap)
	var removed []string
	kept := m.keys[:0:0]
	for _, k := range m.keys {
		if !k.Retired.IsZero() && !k.Retired.After(cutoff) {
			if err := m.store.Delete(ctx, k.ID); err != nil {
				return removed, err
			}
			removed = append(removed, k.ID)
			continue
		}
		kept = append(kept, k)
	}
	m.keys = kept
	return removed, nil
}

// MinOverlap is the shortest overlap window allowed: it must outlast the
// JWKS cache (5 minutes) and every token signed just before a rotation
// (ID and access tokens live minutes, not hours).
const MinOverlap = time.Hour

// Rotation is the rotation policy and job (sub-task #120).
type Rotation struct {
	// After is the age at which the signing key is replaced (default 30 days).
	After time.Duration
	// Overlap is how long a retired key stays published (default 24 hours).
	Overlap time.Duration
	// Check is how often the job looks (default 1 hour).
	Check time.Duration
}

// WithDefaults fills zero fields and checks the policy is safe.
func (r Rotation) WithDefaults() (Rotation, error) {
	if r.After == 0 {
		r.After = 30 * 24 * time.Hour
	}
	if r.Overlap == 0 {
		r.Overlap = 24 * time.Hour
	}
	if r.Check == 0 {
		r.Check = time.Hour
	}
	switch {
	case r.Overlap < MinOverlap:
		return r, fmt.Errorf("keys: overlap %s is shorter than the minimum %s", r.Overlap, MinOverlap)
	case r.After <= r.Overlap:
		return r, fmt.Errorf("keys: rotation period %s must be longer than the overlap %s", r.After, r.Overlap)
	case r.Check <= 0 || r.Check > r.Overlap:
		return r, errors.New("keys: check interval must be positive and no longer than the overlap")
	}
	return r, nil
}

// Tick runs one step of the job: rotate if the signing key is old enough,
// then prune keys whose overlap has ended.
func (m *Manager) Tick(ctx context.Context, r Rotation) (rotated bool, pruned []string, err error) {
	k, err := m.Signing()
	if err != nil {
		return false, nil, err
	}
	if !m.now().Before(k.Created.Add(r.After)) {
		if _, err := m.Rotate(ctx); err != nil {
			return false, nil, err
		}
		rotated = true
	}
	pruned, err = m.Prune(ctx, r.Overlap)
	return rotated, pruned, err
}

// Run ticks every r.Check until ctx ends.
func (m *Manager) Run(ctx context.Context, r Rotation, log *slog.Logger) {
	t := time.NewTicker(r.Check)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rotated, pruned, err := m.Tick(ctx, r)
			if err != nil {
				log.Error("key rotation failed", "err", err)
				continue
			}
			if rotated {
				k, _ := m.Signing()
				log.Info("signing key rotated", "kid", k.ID)
			}
			for _, id := range pruned {
				log.Info("retired signing key removed", "kid", id)
			}
		}
	}
}
