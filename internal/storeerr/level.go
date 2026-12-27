// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storeerr

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// patience is how long a caller waits before its leaving is worth a look: a
// store answers within milliseconds, and the timeouts of clients and proxies
// are longer than this.
const patience = time.Second

type startKey struct{}

// WithStart returns ctx with the time its request began, for Level and
// Elapsed.
func WithStart(ctx context.Context, start time.Time) context.Context {
	return context.WithValue(ctx, startKey{}, start)
}

// Level returns the level to log err at, the failure of a call made for the
// request of ctx. A failure is an error, whatever its text says: a store may
// report a cancellation nobody asked for. Only when the request was canceled
// and err says so too is there no fault but a caller that left: worth a
// warning when it had waited for a second or for an unknown time, since the
// server may be slow, and no more than information before that.
func Level(ctx context.Context, err error) slog.Level {
	if !errors.Is(ctx.Err(), context.Canceled) || !errors.Is(err, context.Canceled) {
		return slog.LevelError
	}
	if start, known := ctx.Value(startKey{}).(time.Time); known && time.Since(start) < patience {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}

// Elapsed returns the elapsedMs log attribute: the milliseconds since the
// request of ctx began. It is empty, which log handlers leave out, when that
// is not known.
func Elapsed(ctx context.Context) slog.Attr {
	start, known := ctx.Value(startKey{}).(time.Time)
	if !known {
		return slog.Attr{}
	}
	return slog.Int64("elapsedMs", time.Since(start).Milliseconds())
}
