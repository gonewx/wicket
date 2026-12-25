// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
	core_models "github.com/gonewx/wicket/models"
)

const (
	// refreshTimeout bounds one refresh, cleanup included.
	refreshTimeout = 10 * time.Second
	// hangReportDelay is how long after refreshTimeout a refresh that has
	// still not returned is reported.
	hangReportDelay = time.Second
	// staleWait bounds how long a caller waits for a refresh, counted from its
	// start, when there is a former snapshot to serve.
	staleWait = time.Second
	// closeTimeout bounds how long Close waits for a running refresh.
	closeTimeout = 5 * time.Second
	// maxBackoff is the longest pause between two failing refreshes.
	maxBackoff = 30 * time.Second
	// maxStaleness is the longest time a snapshot is served while the store
	// cannot be read.
	maxStaleness = 24 * time.Hour
)

var (
	errRefreshPanicked = errors.New("keymgmt: the key refresh ended unexpectedly")
	errRefreshTimeout  = fmt.Errorf("keymgmt: the key store did not answer in time: %w", context.DeadlineExceeded)
)

// snapshot is one consistent view of the key records.
type snapshot struct {
	builtAt    time.Time
	freshUntil time.Time
	staleUntil time.Time
	// signing holds every key that may sign, best first.
	signing []SigningCandidate
	// signingErr says why signing is empty.
	signingErr error
	// validation and validationErr capture the JWKS-facing outcome.
	validation    []*core_models.SecurityKeyInfo
	validationErr error
}

// fresh reports whether the snapshot answers without asking the store. A clock
// set back to before it was built makes it outdated.
func (s *snapshot) fresh(now time.Time) bool {
	return s != nil && !now.Before(s.builtAt) && now.Before(s.freshUntil)
}

// usable reports whether the snapshot may still answer when a refresh fails.
func (s *snapshot) usable(now time.Time) bool {
	return s != nil && now.Before(s.staleUntil)
}

// signingAt returns the unexpired signing keys, or only the best of them.
func (s *snapshot) signingAt(now time.Time, multiple bool) []SigningCandidate {
	var out []SigningCandidate
	for _, c := range s.signing {
		if !c.NotAfter.IsZero() && !now.Before(c.NotAfter) {
			continue
		}
		out = append(out, c)
		if !multiple {
			break
		}
	}
	return out
}

// refresh is one run of the refresh goroutine. Its result is published before
// the cleanup, so that callers do not wait for that.
type refresh struct {
	// startedAt is on the wall clock, which the time limits use; requestedAt is
	// on the clock of the host.
	startedAt   time.Time
	requestedAt time.Time
	// settled is guarded by Manager.mu; snap and err are set before published
	// closes and do not change afterwards.
	settled   bool
	snap      *snapshot
	err       error
	published chan struct{}
	done      chan struct{}
}

// backoff spaces out refreshes that do not end with a signing key.
type backoff struct {
	failures int
	since    time.Time
	err      error
}

func (b *backoff) pause() time.Duration {
	if b.failures == 0 {
		return 0
	}
	if b.failures > 5 {
		return maxBackoff
	}
	return time.Second << (b.failures - 1)
}

// holds reports whether the pause lasts at now. A clock set back ends it.
func (b *backoff) holds(now time.Time) bool {
	return b.failures > 0 && !now.Before(b.since) && now.Before(b.since.Add(b.pause()))
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// currentSnapshot returns a snapshot to answer from, refreshing it when it is
// outdated. It returns nil without an error when the manager is disabled.
func (m *Manager) currentSnapshot(ctx context.Context) (*snapshot, error) {
	if !m.ready() {
		if m.isClosed() {
			return nil, ErrClosed
		}
		return nil, nil
	}
	configErr := m.validateConfig()
	for {
		now := m.clock.Now()
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, ErrClosed
		}
		if configErr != nil || !m.cfg.Enabled {
			m.mu.Unlock()
			return nil, configErr
		}
		snap := m.snapshot
		if snap.fresh(now) {
			m.mu.Unlock()
			return snap, nil
		}
		run := m.refresh
		if run == nil {
			if m.backoff.holds(now) {
				err := m.backoff.err
				m.mu.Unlock()
				if snap.usable(now) {
					return snap, nil
				}
				return nil, err
			}
			run = m.startRefresh(now)
		}
		// A refresh that has published its result is only cleaning up. The
		// next one starts when it has ended.
		awaited, answers := run.published, true
		if run.settled {
			awaited, answers = run.done, false
		}
		m.mu.Unlock()

		limit := refreshTimeout
		if snap.usable(now) {
			limit = staleWait
		}
		timer := time.NewTimer(time.Until(run.startedAt.Add(limit)))
		select {
		case <-awaited:
		case <-timer.C:
		case <-ctx.Done():
		case <-m.base.Done():
		}
		timer.Stop()

		switch {
		case isClosed(m.base.Done()):
			return nil, ErrClosed
		case isClosed(awaited) && !answers:
			continue
		case isClosed(awaited) && run.snap != nil:
			return run.snap, nil
		case snap.usable(m.clock.Now()):
			return snap, nil
		case isClosed(awaited):
			return nil, run.err
		case ctx.Err() != nil:
			return nil, ctx.Err()
		default:
			return nil, errRefreshTimeout
		}
	}
}

// startRefresh starts the refresh goroutine. Callers hold m.mu and have seen
// that none is running.
func (m *Manager) startRefresh(now time.Time) *refresh {
	run := &refresh{startedAt: time.Now(), requestedAt: now, published: make(chan struct{}), done: make(chan struct{})}
	m.refresh = run
	go m.runRefresh(run)
	return run
}

// runRefresh is the refresh goroutine. Its context comes from the manager, not
// from the request that started it: the result serves every request, so it
// must not depend on the cancellation or the values of one.
func (m *Manager) runRefresh(run *refresh) {
	ctx, cancel := context.WithTimeout(m.base, refreshTimeout)
	hanging := time.AfterFunc(refreshTimeout+hangReportDelay, func() {
		m.logGuarded(slog.LevelError, "the key store has not returned from a call beyond its time limit; no refresh can start until it does")
	})
	completed := false
	defer func() {
		// The panic value may hold key material, so it is dropped. A
		// goroutine that exits without a panic ends up here as well.
		_ = recover()
		hanging.Stop()
		cancel()
		if !completed {
			m.publish(run, m.nowGuarded(run.requestedAt), nil, errRefreshPanicked)
			m.logGuarded(slog.LevelError, "the key refresh ended with a panic")
		}
		m.mu.Lock()
		m.refresh = nil
		m.mu.Unlock()
		close(run.done)
	}()
	m.refreshOnce(ctx, run)
	completed = true
}

// logGuarded logs where a panic of the logger could not be handled.
func (m *Manager) logGuarded(level slog.Level, msg string) {
	defer func() { _ = recover() }()
	m.log(level, msg)
}

// nowGuarded reads the clock of the host where a panic could not be handled.
func (m *Manager) nowGuarded(fallback time.Time) (now time.Time) {
	defer func() {
		if recover() != nil {
			now = fallback
		}
	}()
	return m.clock.Now()
}

func (m *Manager) refreshOnce(ctx context.Context, run *refresh) {
	m.reportReversibleProtection()
	p := &pass{m: m, ctx: ctx, now: m.clock.Now()}
	if err := p.read(); err != nil {
		m.publish(run, m.clock.Now(), nil, err)
		m.reportReadFailure(err)
		return
	}
	if m.work.readFailures > 0 {
		m.log(slog.LevelInfo, "the key store can be read again", "failures", m.work.readFailures)
		m.work.readFailures = 0
	}
	p.advance()
	snap := p.buildSnapshot()
	m.publish(run, m.clock.Now(), snap, snap.signingErr)
	if !p.heldBack {
		delete(m.work.notices, noticeHeldBack)
	}
	if !p.createFailed {
		delete(m.work.notices, noticeFailed)
	}
	if snap.signingErr == nil {
		delete(m.work.notices, noticeNoKey)
	} else if m.base.Err() == nil && m.work.noteworthy(noticeNoKey, snap.signingErr.Error(), p.now) {
		m.log(slog.LevelError, "no signing key is available", "autoCreate", m.cfg.AutoCreate)
	}
	p.cleanUp()
}

// publish hands over the result of a refresh and releases its waiters. Only the
// first result of a refresh counts.
func (m *Manager) publish(run *refresh, now time.Time, snap *snapshot, err error) {
	m.mu.Lock()
	if run.settled {
		m.mu.Unlock()
		return
	}
	run.settled = true
	run.snap = snap
	run.err = err
	if snap != nil {
		m.snapshot = snap
	}
	if err == nil {
		m.backoff = backoff{}
	} else {
		m.backoff.failures++
		m.backoff.since = now
		m.backoff.err = err
	}
	m.mu.Unlock()
	close(run.published)
}

func (m *Manager) reportReadFailure(err error) {
	if m.base.Err() != nil {
		return
	}
	m.work.readFailures++
	m.mu.Lock()
	snap, pause := m.snapshot, m.backoff.pause()
	m.mu.Unlock()
	args := []any{storeerr.Attr(err), "retryAfter", pause}
	if snap != nil {
		args = append(args, "staleUntil", snap.staleUntil)
	}
	if snap != nil && !snap.usable(m.clock.Now()) {
		m.log(slog.LevelError, "the key store cannot be read and the last snapshot is too old to use", args...)
		return
	}
	m.log(slog.LevelWarn, "the key store cannot be read", args...)
}

// reportReversibleProtection logs once when the protection provider only
// encodes. Without a logger it uses the default one, because the private keys
// are then stored readable.
func (m *Manager) reportReversibleProtection() {
	if m.work.protectionChecked {
		return
	}
	err := m.protector.check()
	if errors.Is(err, ErrProtectorUnavailable) {
		return
	}
	m.work.protectionChecked = true
	if err == nil {
		return
	}
	logger := m.logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error("the data protection provider only encodes: private signing keys are stored readable. Use a provider that encrypts; a future major version will refuse to run without one")
}
