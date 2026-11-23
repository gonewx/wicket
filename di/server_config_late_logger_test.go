// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// bufferLogger writes text records at level and above into a buffer.
func bufferLogger(level slog.Level) (*slog.Logger, *bytes.Buffer) {
	buffer := &bytes.Buffer{}
	return slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: level})), buffer
}

func TestServerConfigLoggerBindsLate(t *testing.T) {
	t.Parallel()

	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	capture, captureOut := bufferLogger(slog.LevelDebug)
	config := &ServerConfig{}
	logger := newServerConfigLogger(config, fallback)

	config.SetLogger(capture)
	logger.Info("late")

	require.Contains(t, captureOut.String(), "msg=late")
	require.Empty(t, fallbackOut.String())
}

func TestServerConfigLoggerUsesFallbackWhenUnset(t *testing.T) {
	t.Parallel()

	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	logger := newServerConfigLogger(&ServerConfig{}, fallback)

	logger.Info("unset")

	require.Contains(t, fallbackOut.String(), "msg=unset")
}

func TestServerConfigLoggerHonorsEarlySet(t *testing.T) {
	t.Parallel()

	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	capture, captureOut := bufferLogger(slog.LevelDebug)
	config := &ServerConfig{}
	config.SetLogger(capture)
	logger := newServerConfigLogger(config, fallback)

	logger.Info("early")

	require.Contains(t, captureOut.String(), "msg=early")
	require.Empty(t, fallbackOut.String())
}

func TestServerConfigLoggerDerivedLoggersBindLate(t *testing.T) {
	t.Parallel()

	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	capture, captureOut := bufferLogger(slog.LevelDebug)
	config := &ServerConfig{}
	logger := newServerConfigLogger(config, fallback)
	derived := logger.With("k", "v").WithGroup("g")
	sibling := logger.With("s", "t")

	config.SetLogger(capture)
	derived.Info("m", "a", 1)
	sibling.Info("n")

	lines := strings.Split(strings.TrimSpace(captureOut.String()), "\n")
	require.Len(t, lines, 2)
	require.Contains(t, lines[0], "msg=m k=v g.a=1")
	require.Contains(t, lines[1], "msg=n s=t")
	require.NotContains(t, lines[1], "k=v")
	require.Empty(t, fallbackOut.String())

	// Switching the target again re-resolves the derived handler.
	next, nextOut := bufferLogger(slog.LevelDebug)
	config.SetLogger(next)
	derived.Info("again", "b", 2)
	require.Contains(t, nextOut.String(), "msg=again k=v g.b=2")
}

func TestServerConfigLoggerFollowsTargetLevel(t *testing.T) {
	t.Parallel()

	fallback, _ := bufferLogger(slog.LevelDebug)
	capture, captureOut := bufferLogger(slog.LevelWarn)
	config := &ServerConfig{}
	logger := newServerConfigLogger(config, fallback)
	config.SetLogger(capture)

	require.False(t, logger.Enabled(context.Background(), slog.LevelInfo))
	logger.Info("dropped")
	require.Empty(t, captureOut.String())

	require.True(t, logger.Enabled(context.Background(), slog.LevelWarn))
	logger.Warn("kept")
	require.Contains(t, captureOut.String(), "msg=kept")
}

func TestServerConfigLoggerSelfReferenceUsesFallback(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"root", "derived"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fallback, fallbackOut := bufferLogger(slog.LevelDebug)
			config := &ServerConfig{}
			logger := newServerConfigLogger(config, fallback)
			if name == "root" {
				config.SetLogger(logger)
			} else {
				config.SetLogger(logger.With("x", "y"))
			}

			logger.Info("self")

			require.Contains(t, fallbackOut.String(), "msg=self")
		})
	}
}

func TestServerConfigLoggerSelfReferenceThroughRoot(t *testing.T) {
	root, err := NewRoot()
	require.NoError(t, err)
	fallbackLogger := root.Ptr_Logger()
	root.ServerConfig().SetLogger(fallbackLogger)

	require.NotPanics(t, func() {
		fallbackLogger.Debug("self through root")
	})
}

func TestServerConfigLoggerNilConfigIsFallback(t *testing.T) {
	t.Parallel()

	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	logger := newServerConfigLogger(nil, fallback)

	require.Same(t, fallback, logger)
	logger.Info("nil config")
	require.Contains(t, fallbackOut.String(), "msg=\"nil config\"")
}

func TestServerConfigLoggerConcurrentSetAndLog(t *testing.T) {
	t.Parallel()

	fallback, _ := bufferLogger(slog.LevelDebug)
	config := &ServerConfig{}
	// One derived logger shared by all writers, so its resolution cache is
	// read and replaced concurrently.
	derived := newServerConfigLogger(config, fallback).With("k", "v")
	discard := slog.New(slog.DiscardHandler)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for range 1000 {
			config.SetLogger(discard)
			config.SetLogger(nil)
		}
	}()
	for range 2 {
		go func() {
			defer wg.Done()
			for range 1000 {
				derived.Info("concurrent")
			}
		}()
	}
	wg.Wait()
}
