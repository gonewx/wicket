// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// departingStore fails every read and registration with what fail returns.
type departingStore struct {
	storage.ClientRegistrationStore
	fail func(context.Context) error
}

func (s departingStore) RegisterClient(ctx context.Context, _ *models.ClientRegistration) (int, error) {
	return 0, s.fail(ctx)
}

func (s departingStore) FindClientRegistration(ctx context.Context, _ string) (*models.ClientRegistration, error) {
	return nil, s.fail(ctx)
}

// A caller that hangs up is no fault of the server; a store that fails is.
func TestStoreFailureLogLevel(t *testing.T) {
	untilLeft := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	for name, tc := range map[string]struct {
		started time.Duration
		leaves  bool
		fail    func(context.Context) error
		want    string
	}{
		"the store reports a cancellation nobody asked for": {0, false, func(context.Context) error { return context.Canceled }, "ERROR"},
		"the store fails while the caller leaves":           {0, true, func(context.Context) error { return errors.New("disk: detail") }, "ERROR"},
		"the caller leaves soon":                            {0, true, untilLeft, "INFO"},
		"the caller leaves after a while":                   {time.Second, true, untilLeft, "WARN"},
	} {
		for operation, message := range map[string]string{
			"register": "client registration could not be stored",
			"read":     "client registration could not be loaded",
		} {
			t.Run(operation+"/"+name, func(t *testing.T) {
				f := newFixture(t, fixtureOptions{})
				f.handler.services.Store = departingStore{f.store, tc.fail}
				ctx, leave := context.WithCancel(storeerr.WithStart(context.Background(), time.Now().Add(-tc.started)))
				defer leave()
				if tc.leaves {
					leave()
				}
				request := httptest.NewRequestWithContext(ctx, http.MethodPost, testBaseUrl+"/connect/register",
					strings.NewReader(`{"redirect_uris":["https://client.example/cb"]}`))
				request.Header.Set("Content-Type", "application/json")
				if operation == "read" {
					request = httptest.NewRequestWithContext(ctx, http.MethodGet, testBaseUrl+"/connect/register?client_id=c", nil)
					request.Header.Set("Authorization", "Bearer token")
				}
				recorder := httptest.NewRecorder()
				if err := f.handler.Process(recorder, request); err != nil || recorder.Code != http.StatusInternalServerError {
					t.Fatalf("%v, status %d", err, recorder.Code)
				}
				logs := f.logs.String()
				if strings.Count(logs, "\n") != 1 || !strings.Contains(logs, "level="+tc.want+" msg=\""+message+"\"") ||
					!strings.Contains(logs, " elapsedMs=") || strings.Contains(logs, "detail") {
					t.Errorf("want one record at %s with elapsedMs:\n%s", tc.want, logs)
				}
			})
		}
	}
}
