// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storeerr_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
)

func TestLevel(t *testing.T) {
	t.Parallel()
	ago := func(d time.Duration) context.Context {
		return storeerr.WithStart(context.Background(), time.Now().Add(-d))
	}
	left := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return ctx
	}
	expired, cancel := context.WithDeadline(ago(0), time.Now().Add(-time.Second))
	defer cancel()
	canceled := storeerr.Fixed("read failed", context.Canceled)

	for name, tc := range map[string]struct {
		ctx  context.Context
		err  error
		want slog.Level
	}{
		"request goes on, store fails":          {ago(0), errors.New("disk"), slog.LevelError},
		"request goes on, store reports cancel": {ago(0), canceled, slog.LevelError},
		"request canceled, store fails":         {left(ago(0)), errors.New("disk"), slog.LevelError},
		"request canceled at once":              {left(ago(0)), canceled, slog.LevelInfo},
		"request canceled after a second":       {left(ago(time.Second)), canceled, slog.LevelWarn},
		"request canceled, start unknown":       {left(context.Background()), canceled, slog.LevelWarn},
		"request timed out by the server":       {expired, storeerr.Fixed("read failed", context.DeadlineExceeded), slog.LevelError},
	} {
		if got := storeerr.Level(tc.ctx, tc.err); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestElapsed(t *testing.T) {
	t.Parallel()
	if got := storeerr.Elapsed(context.Background()); !got.Equal(slog.Attr{}) {
		t.Errorf("start unknown: %v, want no attribute", got)
	}
	got := storeerr.Elapsed(storeerr.WithStart(context.Background(), time.Now().Add(-1500*time.Millisecond)))
	if got.Key != "elapsedMs" || got.Value.Kind() != slog.KindInt64 || got.Value.Int64() < 1500 || got.Value.Int64() > 60000 {
		t.Errorf("%v, want elapsedMs of about 1500", got)
	}
}
