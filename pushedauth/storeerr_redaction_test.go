// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package pushedauth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// notFoundEchoStore answers Take with a not-found error that echoes the
// handle, as a store wrapping storage.ErrNotFound with its key might.
type notFoundEchoStore struct {
	storage.PushedAuthorizationRequestStore
}

func (notFoundEchoStore) TakePushedAuthorizationRequest(_ context.Context, key string) (*storage_models.PushedAuthorizationRequest, error) {
	return nil, fmt.Errorf("%s take %s: %w", storeerrecho.Marker, key, errors.Join(storage.ErrNotFound, storeerrecho.ErrEcho))
}

// TestStoreErrRedactionService drives each pushed authorization request
// store call of the exported Service methods into an echoing failure and
// checks that the returned error names the operation and the store error's
// type only, never the request_uri, its storage key, the client id or the
// echo marker, while errors.Is still reaches the store error (DW-614).
func TestStoreErrRedactionService(t *testing.T) {
	t.Parallel()

	const clientId = "storeerr-pushed-client-4be1"
	ctx := context.Background()
	client := storage_models.NewClient()
	client.ClientId = clientId
	clients, err := storage_memory.NewMemoryClientStore([]*storage_models.Client{client})
	if err != nil {
		t.Fatal(err)
	}
	protector := sealingProtector{key: []byte("storeerr redaction key")}
	clock := &testClock{now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	inner := storage_memory.NewMemoryPushedAuthorizationRequestStore()
	seeder, err := NewService(inner, protector, clients, Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	requestURI, _, err := seeder.Push(ctx, client, url.Values{
		wicket.AuthorizeRequestClientId: {clientId},
		wicket.AuthorizeRequestScope:    {"openid"},
	})
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	key, err := storage.PushedAuthorizationRequestKey(requestURI)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{requestURI, key, strings.TrimPrefix(requestURI, storage.PushedAuthorizationRequestURIPrefix), clientId}

	for _, tc := range []struct {
		name    string
		method  string
		store   func() (storage.PushedAuthorizationRequestStore, *storeerrecho.PushedAuthorizationRequestStore)
		call    func(*Service) error
		want    string
		matches []error
	}{
		{
			name:   "Service.Push",
			method: "StorePushedAuthorizationRequest",
			call: func(s *Service) error {
				_, _, err := s.Push(ctx, client, url.Values{wicket.AuthorizeRequestClientId: {clientId}})
				return err
			},
			want: "pushedauth: store pushed authorization request: *storeerrecho.Error",
		},
		{
			name:   "Service.Resolve",
			method: "GetPushedAuthorizationRequest",
			call: func(s *Service) error {
				_, _, err := s.Resolve(ctx, requestURI, clientId, "", false)
				return err
			},
			want: "pushedauth: read pushed authorization request: *storeerrecho.Error",
		},
		{
			name:   "Service.Consume",
			method: "TakePushedAuthorizationRequest",
			call:   func(s *Service) error { return s.Consume(ctx, requestURI, clientId) },
			want:   "pushedauth: take pushed authorization request: *storeerrecho.Error",
		},
		{
			name: "Service.Consume/not found",
			store: func() (storage.PushedAuthorizationRequestStore, *storeerrecho.PushedAuthorizationRequestStore) {
				return notFoundEchoStore{PushedAuthorizationRequestStore: inner}, nil
			},
			call:    func(s *Service) error { return s.Consume(ctx, requestURI, clientId) },
			want:    "pushedauth: request_uri already consumed: take pushed authorization request: *fmt.wrapError",
			matches: []error{ErrRequestUriConsumed, storage.ErrNotFound},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var store storage.PushedAuthorizationRequestStore
			var echo *storeerrecho.PushedAuthorizationRequestStore
			if tc.store != nil {
				store, echo = tc.store()
			} else {
				echo = &storeerrecho.PushedAuthorizationRequestStore{Inner: inner, Fail: storeerrecho.Only(tc.method)}
				store = echo
			}
			service, err := NewService(store, protector, clients, Options{Clock: clock})
			if err != nil {
				t.Fatal(err)
			}

			err = tc.call(service)
			if err == nil {
				t.Fatalf("%s did not surface the store failure", tc.name)
			}
			if echo != nil {
				if failed := echo.Failed(); len(failed) != 1 || failed[0] != tc.method {
					t.Fatalf("failed = %v, want [%s]", failed, tc.method)
				}
			}
			for _, target := range append([]error{storeerrecho.ErrEcho}, tc.matches...) {
				if !errors.Is(err, target) {
					t.Fatalf("errors.Is(%v, %v) = false", err, target)
				}
			}
			if leaks := storeerrecho.Leaks(err.Error(), secrets...); len(leaks) > 0 {
				t.Fatalf("error %q leaks %v", err, leaks)
			}
			if err.Error() != tc.want {
				t.Fatalf("error = %q, want %q", err, tc.want)
			}
		})
	}
}
