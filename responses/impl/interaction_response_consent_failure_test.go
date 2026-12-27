// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/test/common"
)

// The request ends with an error page when the remembered consent cannot be
// read, so that is a fault of the server unless the caller has left.
func TestRememberedConsentFailureLogLevel(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		waited time.Duration
		left   bool
		err    error
		want   string
	}{
		"the store fails":             {0, false, errors.New("disk"), "ERROR"},
		"canceled, the caller waits":  {0, false, context.Canceled, "ERROR"},
		"another fault, caller left":  {0, true, errors.New("disk"), "ERROR"},
		"the caller left soon":        {0, true, context.Canceled, "INFO"},
		"the caller left after 1.1 s": {1100 * time.Millisecond, true, context.Canceled, "WARN"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, leave := context.WithCancel(storeerr.WithStart(context.Background(), time.Now().Add(-tc.waited)))
			defer leave()
			if tc.left {
				leave()
			}
			consent := common.NewMockConsentService()
			consent.RequiresConsentErr = tc.err
			logs := &bytes.Buffer{}
			g := consentGenerator(consent)
			g.logger = slog.New(slog.NewTextHandler(logs, nil))

			response := g.HandleConsent(ctx, consentRequest(t), nil)

			require.ErrorIs(t, response.Error, wicket.AuthorizeErrorsServerError)
			require.Contains(t, logs.String(), "level="+tc.want+" msg=\"evaluating remembered consent failed\"")
			require.Contains(t, logs.String(), "elapsedMs=")
		})
	}
}
