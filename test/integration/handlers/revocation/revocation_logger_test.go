// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package revocation

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// recordCapture keeps the message of every record it receives.
type recordCapture struct {
	mu       sync.Mutex
	messages []string
}

func (c *recordCapture) Enabled(context.Context, slog.Level) bool { return true }

func (c *recordCapture) Handle(_ context.Context, record slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.messages = append(c.messages, record.Message)
	return nil
}

func (c *recordCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *recordCapture) WithGroup(string) slog.Handler      { return c }

func (c *recordCapture) captured() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.messages...)
}

// DW-27: a logger set after the pipeline is built still receives core logs.
func TestRevocationLogsReachLoggerSetAfterInitialize(t *testing.T) {
	pipeline := newRevocationPipeline(t)
	capture := &recordCapture{}
	pipeline.Root.ServerConfig().SetLogger(slog.New(capture))

	answer := revokeAs(t, pipeline, clientA, "unknown-token", "")
	require.Equal(t, http.StatusOK, answer.status, "revocation: %s", answer.body)

	require.NotEmpty(t, capture.captured())
}
