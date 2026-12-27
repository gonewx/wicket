// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// A server_error holds no cause: the validator recorded it at its own level.
// So it only counts whether the caller is gone.
func TestMiddlewareLogLevelOfACanceledRequest(t *testing.T) {
	t.Parallel()
	serverError := fmt.Errorf("authorize request validation failed: %w", wicket.AuthorizeErrorsServerError)
	for name, tc := range map[string]struct {
		leaves bool
		err    error
		want   string
	}{
		"canceled, the caller left":      {true, fmt.Errorf("read: %w", context.Canceled), "INFO"},
		"canceled, the caller waits":     {false, fmt.Errorf("read: %w", context.Canceled), "ERROR"},
		"another fault, the caller left": {true, errors.New("disk"), "ERROR"},
		"server_error, the caller left":  {true, serverError, "INFO"},
		"server_error, the caller waits": {false, serverError, "ERROR"},
	} {
		logger, buf := newBufferLogger()
		h := NewMiddleware(logger, stubRouter{handler: errHandler{err: tc.err}}).Use(http.NotFoundHandler())
		ctx, leave := context.WithCancel(ContextWithScope(context.Background(), &parentScope{child: &closeErrScope{}}))
		if tc.leaves {
			leave()
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/connect/authorize", nil))
		leave()
		if out := buf.String(); rec.Code != 500 || strings.Count(out, "level=") != 1 || !strings.Contains(out, "level="+tc.want) || !strings.Contains(out, "elapsedMs=") {
			t.Errorf("%s: %d, want one record at %s with elapsedMs: %s", name, rec.Code, tc.want, out)
		}
	}
}
