// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// A code that could not be stored for a caller that left is no fault of the
// server.
func TestAuthorizeResponseFailureLogLevel(t *testing.T) {
	t.Parallel()

	canceled := fmt.Errorf("store code: %w", context.Canceled)
	for name, tc := range map[string]struct {
		waited time.Duration
		left   bool
		err    error
		want   string
	}{
		"canceled, the caller waits":  {0, false, canceled, "ERROR"},
		"another fault, caller left":  {0, true, errors.New("disk"), "ERROR"},
		"the caller left soon":        {0, true, canceled, "INFO"},
		"the caller left after 1.1 s": {1100 * time.Millisecond, true, canceled, "WARN"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, leave := context.WithCancel(storeerr.WithStart(context.Background(), time.Now().Add(-tc.waited)))
			defer leave()
			if tc.left {
				leave()
			}
			logs := &bytes.Buffer{}
			base := newBaseHandler(nil, responses_models.NewInteractionResponse(), nil, tc.err)
			base.logger = slog.New(slog.NewTextHandler(logs, nil))
			if _, err := base.dispatch(ctx, validators_models.NewAuthorizeRequestValidationResult(validRequest()), nil); err != nil {
				t.Fatalf("dispatch: %v", err)
			}
			if !strings.Contains(logs.String(), "level="+tc.want+" msg=\"the authorization response could not be created\"") || !strings.Contains(logs.String(), "elapsedMs=") {
				t.Errorf("log = %q, want level %s and elapsedMs", logs, tc.want)
			}
		})
	}
}
