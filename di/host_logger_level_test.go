// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The level of the default logger does not limit the logger of a host. It
// did not before the default changed either.
func TestHostLoggerKeepsDebug(t *testing.T) {
	logs := &bytes.Buffer{}
	h := tokenServer(t, func(s *setup) {
		s.config.SetLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	})
	logs.Reset()

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, authorizeUrl, nil))

	if !strings.Contains(logs.String(), "level=DEBUG") {
		t.Errorf("the logger of the host received no DEBUG record:\n%s", logs)
	}
}
