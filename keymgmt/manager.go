// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/internal/storeerr"
	core_models "github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/tokens"
)

// Conservative zero-value defaults applied when the host leaves a field unset.
const (
	defaultRotationInterval  = 90 * 24 * time.Hour
	defaultRetentionDuration = 14 * 24 * time.Hour
	defaultCacheTTL          = 5 * time.Minute
	defaultClockSkew         = 5 * time.Minute
	maxDefaultLeadTime       = 24 * time.Hour
)

// Config is the resolved manager configuration. It is derived from the host
// options in the composition root; zero-valued durations receive conservative
// defaults before the manager runs.
type Config struct {
	Enabled bool
	// AutoCreate lets the manager create a key when it has none to sign with.
	// Rotation creates the next key ahead of time whatever its value.
	AutoCreate       bool
	RotationInterval time.Duration
	// ActivationLeadTime is how long a new key is published before it signs.
	// Zero means 24 hours, or a quarter of RotationInterval when that is
	// shorter. The manager uses at least CacheTTL plus ClockSkew.
	ActivationLeadTime time.Duration
	RetentionDuration  time.Duration
	AllowedAlgorithms  []string
	DefaultAlgorithm   string
	CacheTTL           time.Duration
	// ClockSkew is the largest difference between the clocks of any two
	// instances under which every key is published before it signs.
	ClockSkew time.Duration
	// AllowMultipleActive returns every ripe active key as a signing candidate
	// instead of only the preferred one.
	AllowMultipleActive  bool
	TokenLifetimeCeiling time.Duration
}

// SigningCandidate is one active key whose private material has been
// recovered, ready for signing selection by the consumer surface.
type SigningCandidate struct {
	Credential *tokens.SigningCredentials
	Priority   int
	NotBefore  time.Time
	NotAfter   time.Time
	CreatedAt  time.Time
}

// Manager maintains the key lifecycle, rotation and cached snapshots. It is
// inert when disabled. When enabled it is the exclusive source of signing
// credentials and contributes its public keys to JWKS output.
//
// Requests are answered from a snapshot of the key store. A request that finds
// it outdated starts a refresh in a goroutine of its own, at most one at a
// time and limited to ten seconds; there is no permanent or timed background
// work. Close ends a running refresh.
type Manager struct {
	cfg       Config
	store     RecordStore
	protector *keyProtector
	clock     Clock
	entropy   Entropy
	logger    *slog.Logger

	configOnce sync.Once
	configErr  error

	// base is the parent context of every refresh; stop cancels it.
	base context.Context
	stop context.CancelFunc

	// mu guards the fields below. No store, protector or logger is called
	// while it is held.
	mu       sync.Mutex
	closed   bool
	snapshot *snapshot
	refresh  *refresh
	backoff  backoff

	// work belongs to the refresh goroutine.
	work workState

	reportedMu sync.Mutex
	reported   map[string]bool
}

// NewManager builds a manager from resolved configuration and injected seams.
// It resolves zero-value defaults but defers validation and the first key
// bootstrap until the first signing or validation access, so an assembled but
// unused manager never performs cryptographic work. Nil seams fall back to the
// same defaults the composition root applies, so a directly constructed manager
// degrades safely instead of panicking; a nil protection provider stays nil, so
// no key can be created.
//
// The clock, the store and the protection provider are used from the refresh
// goroutine as well as from callers. Close the manager when it is no longer
// needed.
func NewManager(cfg Config, store RecordStore, provider dp.DataProtectionProvider, clock Clock, entropy Entropy, logger *slog.Logger) *Manager {
	if store == nil {
		store = NewMemoryRecordStore()
	}
	if clock == nil {
		clock = systemClock{}
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	base, stop := context.WithCancel(context.Background())
	return &Manager{
		cfg:       resolveDefaults(cfg),
		store:     store,
		protector: newKeyProtector(provider),
		clock:     clock,
		entropy:   entropy,
		logger:    logger,
		base:      base,
		stop:      stop,
		reported:  map[string]bool{},
	}
}

// systemClock is the wall-clock fallback for a nil injected clock.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// resolveDefaults fills conservative defaults for zero-valued fields.
func resolveDefaults(cfg Config) Config {
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = defaultCacheTTL
	}
	if cfg.ClockSkew == 0 {
		cfg.ClockSkew = defaultClockSkew
	}
	if cfg.RotationInterval == 0 {
		cfg.RotationInterval = defaultRotationInterval
	}
	if cfg.RetentionDuration == 0 {
		cfg.RetentionDuration = defaultRetentionDuration
	}
	if cfg.ActivationLeadTime == 0 {
		cfg.ActivationLeadTime = min(maxDefaultLeadTime, cfg.RotationInterval/4)
	}
	if len(cfg.AllowedAlgorithms) > 0 && cfg.DefaultAlgorithm == "" {
		cfg.DefaultAlgorithm = cfg.AllowedAlgorithms[0]
	}
	return cfg
}

// Enabled reports whether the manager provides signing material.
func (m *Manager) Enabled() bool { return m.cfg.Enabled }

// AllowedAlgorithms returns the configured allowed algorithm set used to
// constrain signing selection when the manager is enabled.
func (m *Manager) AllowedAlgorithms() []string {
	return append([]string(nil), m.cfg.AllowedAlgorithms...)
}

// validateConfig enforces the startup constraints. It runs once; the result is
// cached because configuration cannot change after assembly.
func (m *Manager) validateConfig() error {
	m.configOnce.Do(func() { m.configErr = m.checkConfig() })
	return m.configErr
}

func (m *Manager) checkConfig() error {
	if !m.cfg.Enabled {
		return nil
	}
	if len(m.cfg.AllowedAlgorithms) == 0 {
		return fmt.Errorf("%w: enabled manager requires at least one allowed algorithm", ErrConfiguration)
	}
	for _, alg := range m.cfg.AllowedAlgorithms {
		if !isSupportedAlgorithm(alg) {
			return fmt.Errorf("%w: unsupported allowed algorithm %q", ErrConfiguration, alg)
		}
	}
	if !m.algorithmAllowed(m.cfg.DefaultAlgorithm) {
		return fmt.Errorf("%w: default algorithm %q not in allowed set", ErrConfiguration, m.cfg.DefaultAlgorithm)
	}
	for name, d := range map[string]time.Duration{
		"RotationInterval":   m.cfg.RotationInterval,
		"ActivationLeadTime": m.cfg.ActivationLeadTime,
		"RetentionDuration":  m.cfg.RetentionDuration,
		"CacheTTL":           m.cfg.CacheTTL,
		"ClockSkew":          m.cfg.ClockSkew,
	} {
		if d < 0 {
			return fmt.Errorf("%w: %s must not be negative", ErrConfiguration, name)
		}
	}
	if m.cfg.ActivationLeadTime >= m.cfg.RotationInterval {
		return fmt.Errorf("%w: ActivationLeadTime must be shorter than RotationInterval", ErrConfiguration)
	}
	// Signing-gap and retention adequacy are warnings, not startup failures.
	// An instance may keep signing with a key for as long as it serves an old
	// snapshot, so that time counts towards the retention.
	if m.cfg.TokenLifetimeCeiling > 0 && m.cfg.RetentionDuration < m.cfg.TokenLifetimeCeiling+m.staleLimit()+m.cfg.ClockSkew {
		m.log(slog.LevelWarn, "RetentionDuration may be shorter than token lifetime plus snapshot lifetime and clock skew",
			"retention", m.cfg.RetentionDuration, "ceiling", m.cfg.TokenLifetimeCeiling)
	}
	// When the window swallows the whole rotation interval, a new key is
	// already followed by the next one.
	if window := m.rotationWindow(); window >= m.cfg.RotationInterval {
		m.log(slog.LevelWarn, "the time a new key is created ahead of expiry is not shorter than RotationInterval",
			"window", window, "rotation", m.cfg.RotationInterval)
	}
	return nil
}

func (m *Manager) algorithmAllowed(alg string) bool {
	return slices.Contains(m.cfg.AllowedAlgorithms, alg)
}

// effectiveLead is the time a candidate must be published before it may
// activate: the configured lead, widened so that every instance has refreshed
// its key set by then even with a differing clock.
func (m *Manager) effectiveLead() time.Duration {
	return max(m.cfg.ActivationLeadTime, m.cfg.CacheTTL+m.cfg.ClockSkew)
}

// rotationWindow is how long before the last usable key expires its successor
// is created: the lead plus room for refreshes that come late.
func (m *Manager) rotationWindow() time.Duration {
	return m.effectiveLead() + 2*m.cfg.CacheTTL + m.cfg.ClockSkew
}

// staleLimit is how long a snapshot may be served while the store cannot be
// read. It ends before a key created after the snapshot may sign anywhere.
func (m *Manager) staleLimit() time.Duration {
	return min(maxStaleness, m.effectiveLead()-m.cfg.ClockSkew)
}

// SigningCandidates returns the signing keys, best first: the preferred active
// key, or every ripe one when AllowMultipleActive is set. While the key store
// cannot be read it answers from the last snapshot, for a limited time and
// never with an expired key. Without a usable key it returns ErrNoSigningKey.
func (m *Manager) SigningCandidates(ctx context.Context) ([]SigningCandidate, error) {
	snap, err := m.currentSnapshot(ctx)
	if err != nil || snap == nil {
		return nil, err
	}
	out := snap.signingAt(m.clock.Now(), m.cfg.AllowMultipleActive)
	if len(out) == 0 {
		if snap.signingErr != nil {
			return nil, snap.signingErr
		}
		// Every key of a former snapshot has expired. Name what keeps the
		// manager from refreshing it.
		m.mu.Lock()
		cause := m.backoff.err
		m.mu.Unlock()
		if cause == nil || errors.Is(cause, ErrNoSigningKey) {
			return nil, ErrNoSigningKey
		}
		return nil, errors.Join(ErrNoSigningKey, cause)
	}
	return out, nil
}

// ValidationKeys returns the public key material for candidate, active and
// retained keys. While the key store cannot be read it answers from the last
// snapshot for as long as SigningCandidates does, and then fails: it never
// returns an empty set in place of an unknown one. A key whose record is
// damaged is left out, unless that leaves no key at all.
func (m *Manager) ValidationKeys(ctx context.Context) ([]*core_models.SecurityKeyInfo, error) {
	snap, err := m.currentSnapshot(ctx)
	if err != nil || snap == nil {
		return nil, err
	}
	if snap.validationErr != nil {
		return nil, snap.validationErr
	}
	return slices.Clone(snap.validation), nil
}

// ExportValidationMaterial lists the public material of currently publishable
// keys without gating on Enabled or running rotation. It supports a host
// draining auto-managed keys into its own validation stores when disabling the
// manager, so already-issued tokens keep resolving through JWKS. It reads the
// store in the calling goroutine, with the context of the caller.
func (m *Manager) ExportValidationMaterial(ctx context.Context) ([]*core_models.SecurityKeyInfo, error) {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	records, err := m.store.List(ctx)
	if err != nil {
		return nil, storeerr.Wrap("list key records", err)
	}
	return m.buildValidation(records, m.clock.Now())
}

// Close cancels a running refresh and waits for it, at most five seconds; it
// returns an error when the key store has not returned by then. Every later
// call of the manager returns ErrClosed, and a repeated Close returns nil.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	running := m.refresh
	m.mu.Unlock()
	m.stop()
	if running == nil {
		return nil
	}
	timer := time.NewTimer(closeTimeout)
	defer timer.Stop()
	select {
	case <-running.done:
		return nil
	case <-timer.C:
		return errors.New("keymgmt: the key store did not return before the close timeout")
	}
}

// log writes to the configured logger, if any.
func (m *Manager) log(level slog.Level, msg string, args ...any) {
	if m.logger != nil {
		m.logger.Log(context.Background(), level, msg, args...)
	}
}

// logKeyOnce warns about one key, once per process for each message.
func (m *Manager) logKeyOnce(r *Record, msg string) {
	id := r.PublicID + "\x00" + msg
	m.reportedMu.Lock()
	known := m.reported[id]
	m.reported[id] = true
	m.reportedMu.Unlock()
	if !known {
		m.log(slog.LevelWarn, msg, keyAttrs(r)...)
	}
}

func keyAttrs(r *Record) []any {
	return []any{"kid", r.PublicID, "algorithm", r.Algorithm, "phase", string(r.Phase)}
}
