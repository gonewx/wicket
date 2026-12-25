// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"
)

// backchannelAuthenticationDeliveriesCloseTimeout bounds how long Close waits
// for the CIBA decisions and notifications in flight.
const backchannelAuthenticationDeliveriesCloseTimeout = 5 * time.Second

// BackchannelAuthenticationDeliveries keeps track of the CIBA decisions being
// written and of the ping notifications sent for them, so that closing the
// container waits for both. A decision and its notification are one
// registration: ending the first before beginning the second would let Close
// return in between.
//
// The container holds one for its lifetime, and
// BackchannelAuthenticationDecisionService registers with it.
type BackchannelAuthenticationDeliveries struct {
	logger *slog.Logger
	// ctx is canceled once Close stops waiting.
	ctx    context.Context
	cancel context.CancelFunc

	// mu guards closed and running together: a registration is either
	// refused or waited for.
	mu      sync.Mutex
	closed  bool
	running int
	// drained is closed when nothing runs any more after closed was set.
	drained chan struct{}
}

var _ io.Closer = (*BackchannelAuthenticationDeliveries)(nil)

// NewBackchannelAuthenticationDeliveries returns an open registry. A nil
// logger records nothing.
func NewBackchannelAuthenticationDeliveries(logger *slog.Logger) *BackchannelAuthenticationDeliveries {
	ctx, cancel := context.WithCancel(context.Background())
	return &BackchannelAuthenticationDeliveries{logger: logger, ctx: ctx, cancel: cancel, drained: make(chan struct{})}
}

// begin registers a decision and reports whether it may proceed; after Close
// it may not. A caller that may proceed calls end exactly once.
func (d *BackchannelAuthenticationDeliveries) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.running++
	return true
}

func (d *BackchannelAuthenticationDeliveries) end() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.running--
	if d.closed && d.running == 0 {
		close(d.drained)
	}
}

// bind returns a context that ends with parent and once Close stops waiting.
func (d *BackchannelAuthenticationDeliveries) bind(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(d.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (d *BackchannelAuthenticationDeliveries) inFlight() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.running
}

// Close refuses further decisions and waits until those in flight are written
// and their clients notified, for 5 seconds at most. It then cancels what
// still runs, logs how much that is and returns without waiting for it. It
// always returns nil; a second call returns at once.
func (d *BackchannelAuthenticationDeliveries) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	idle := d.running == 0
	d.mu.Unlock()
	defer d.cancel()
	if idle {
		return nil
	}

	timer := time.NewTimer(backchannelAuthenticationDeliveriesCloseTimeout)
	defer timer.Stop()
	select {
	case <-d.drained:
	case <-timer.C:
		if count := d.inFlight(); count > 0 && d.logger != nil {
			d.logger.Warn("Backchannel authentication decisions or notifications did not finish before the container closed", slog.Int("count", count))
		}
	}
	return nil
}
