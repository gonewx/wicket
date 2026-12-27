// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientcert

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
)

func TestClientLoadFailureLogLevel(t *testing.T) {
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
			f := newFixture(t)
			logs := &bytes.Buffer{}
			a := NewClientAuthenticator(f.inner, erroringClients{err: tc.err}, nil, Options{TrustedAuthorities: poolOf(f.root.cert)},
				func(string) bool { return true }, fixedClock{now: testNow}, slog.New(slog.NewTextHandler(logs, nil)))

			a.Validate(tlsRequest(url.Values{"client_id": {pkiClientId}}, f.leaf.cert).WithContext(ctx))

			if !strings.Contains(logs.String(), "level="+tc.want+" msg=\"client store failed while loading client\"") || !strings.Contains(logs.String(), "elapsedMs=") {
				t.Errorf("log = %q, want level %s and elapsedMs", logs, tc.want)
			}
		})
	}
}
