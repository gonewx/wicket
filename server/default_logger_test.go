// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"context"
	"log/slog"
	"testing"
)

func TestDefaultLoggerStartsAtInfo(t *testing.T) {
	t.Parallel()

	logger := DefaultLogger()
	if !logger.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("the default logger drops INFO records")
	}
	if logger.Enabled(context.Background(), slog.LevelDebug) {
		t.Error("the default logger writes DEBUG records")
	}
}
