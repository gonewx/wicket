// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

func (f *fixture) delete(t *testing.T, clientId string, header http.Header) result {
	t.Helper()
	return f.sendTo(t, http.MethodDelete, clientId, "", "", header)
}

func requireDeleted(t *testing.T, f *fixture, clientId string) {
	t.Helper()
	if _, err := f.store.MemoryClientRegistrationStore.FindClientRegistration(context.Background(), clientId); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("FindClientRegistration after the deletion: %v, want ErrNotFound", err)
	}
}

func requireRevoked(t *testing.T, f *fixture, clientIds ...string) {
	t.Helper()
	if got := f.revoker.calls(); !slices.Equal(got, clientIds) {
		t.Fatalf("revoked %q, want %q", got, clientIds)
	}
}

func TestDeleteRemovesTheRegistrationAndRevokesTheGrants(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})
	c := f.registerClient(t, secretClientMetadata)
	other := f.registerClient(t, secretClientMetadata)
	revision := f.registration(t, c.clientId).Revision

	r := f.delete(t, c.clientId, bearer(c.token))
	if r.status != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: %s", r.status, r.raw)
	}
	for name, want := range map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache"} {
		if got := r.header.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if r.raw != "" {
		t.Fatalf("body = %q, want none", r.raw)
	}
	if !slices.Equal(f.store.removedRevisions, []int{revision}) {
		t.Fatalf("removed with revisions %v, want [%d]", f.store.removedRevisions, revision)
	}
	requireDeleted(t, f, c.clientId)
	requireRevoked(t, f, c.clientId)
	f.registration(t, other.clientId)

	requireUnauthorized(t, f.read(t, c.clientId, bearer(c.token)), `Bearer error="invalid_token"`)
	requireLogsHold(t, f, c.token, c.secret)
}

func TestDeleteOfADisabledClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})
	c := f.registerClient(t, secretClientMetadata)
	f.setRegistration(t, func(registration *models.ClientRegistration) { registration.Client.Enabled = false })

	if r := f.delete(t, c.clientId, bearer(c.token)); r.status != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", r.status)
	}
	requireDeleted(t, f, c.clientId)
	requireRevoked(t, f, c.clientId)
}

func TestDeleteRefusesUnauthorizedRequests(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		clientId  func(registeredCredentials) string
		header    func(registeredCredentials) http.Header
		prepare   func(*testing.T, *fixture)
		challenge string
	}{
		"without a token": {
			header:    func(registeredCredentials) http.Header { return nil },
			challenge: "Bearer",
		},
		"another scheme": {
			header:    func(c registeredCredentials) http.Header { return http.Header{"Authorization": {"Basic " + c.token}} },
			challenge: "Bearer",
		},
		"a wrong token": {
			header:    func(registeredCredentials) http.Header { return bearer("wrong") },
			challenge: `Bearer error="invalid_token"`,
		},
		"an unknown client": {
			clientId:  func(registeredCredentials) string { return "unknown" },
			challenge: `Bearer error="invalid_token"`,
		},
		"a registration without digest": {
			prepare: func(t *testing.T, f *fixture) {
				f.setRegistration(t, func(registration *models.ClientRegistration) { registration.RegistrationAccessTokenDigest = "" })
			},
			challenge: `Bearer error="invalid_token"`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{})
			c := f.registerClient(t, secretClientMetadata)
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			clientId := c.clientId
			if tc.clientId != nil {
				clientId = tc.clientId(c)
			}
			header := bearer(c.token)
			if tc.header != nil {
				header = tc.header(c)
			}

			requireUnauthorized(t, f.delete(t, clientId, header), tc.challenge)
			if f.store.removalCount() != 0 {
				t.Fatal("the registration was removed")
			}
			requireRevoked(t, f)
			f.registration(t, c.clientId)
		})
	}
}

func TestDeleteOfADeletedClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})
	c := f.registerClient(t, secretClientMetadata)
	if r := f.delete(t, c.clientId, bearer(c.token)); r.status != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", r.status)
	}

	requireUnauthorized(t, f.delete(t, c.clientId, bearer(c.token)), `Bearer error="invalid_token"`)
	if f.store.removalCount() != 1 {
		t.Fatalf("removals = %d, want 1", f.store.removalCount())
	}
	requireRevoked(t, f, c.clientId)
}

func TestDeleteRetriesRevisionConflicts(t *testing.T) {
	t.Parallel()

	t.Run("a concurrent write", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		revision := f.registration(t, c.clientId).Revision
		f.store.onRemove = func(removal int) error {
			if removal == 1 {
				// A concurrent read rotates the secret first.
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					if _, err := issueSecret(registration.Client); err != nil {
						t.Fatal(err)
					}
				})
			}
			return nil
		}

		if r := f.delete(t, c.clientId, bearer(c.token)); r.status != http.StatusNoContent {
			t.Fatalf("status = %d, want 204: %s", r.status, r.raw)
		}
		if !slices.Equal(f.store.removedRevisions, []int{revision, revision + 1}) {
			t.Fatalf("removed with revisions %v, want [%d %d]", f.store.removedRevisions, revision, revision+1)
		}
		requireDeleted(t, f, c.clientId)
		requireRevoked(t, f, c.clientId)
	})
	t.Run("one injected conflict", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onRemove = conflicts(1)

		if r := f.delete(t, c.clientId, bearer(c.token)); r.status != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", r.status)
		}
		if f.store.removalCount() != 2 {
			t.Fatalf("removals = %d, want 2", f.store.removalCount())
		}
		requireRevoked(t, f, c.clientId)
	})
	t.Run("a concurrent change of the registration access token", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onRemove = func(removal int) error {
			if removal == 1 {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					registration.RegistrationAccessTokenDigest = RegistrationAccessTokenDigest("other")
				})
				return storage.ErrVersionConflict
			}
			return nil
		}

		requireUnauthorized(t, f.delete(t, c.clientId, bearer(c.token)), `Bearer error="invalid_token"`)
		if f.store.removalCount() != 1 {
			t.Fatalf("removals = %d, want 1", f.store.removalCount())
		}
		f.registration(t, c.clientId)
		requireRevoked(t, f)
	})
	t.Run("conflicts exhaust the attempts", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		before := f.registration(t, c.clientId)
		f.store.onRemove = conflicts(-1)

		requireServerError(t, f, f.delete(t, c.clientId, bearer(c.token)))
		if f.store.removalCount() != managementAttempts {
			t.Fatalf("removals = %d, want %d", f.store.removalCount(), managementAttempts)
		}
		requireUnchanged(t, f, before)
		requireRevoked(t, f)
		requireLogsHold(t, f, c.token, c.secret, before.RegistrationAccessTokenDigest)
	})
}

func TestDeleteFailures(t *testing.T) {
	t.Parallel()

	t.Run("the registration vanishes", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onRemove = func(int) error { return storage.ErrNotFound }

		requireUnauthorized(t, f.delete(t, c.clientId, bearer(c.token)), `Bearer error="invalid_token"`)
		requireRevoked(t, f)
	})
	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		before := f.registration(t, c.clientId)
		f.store.onRemove = func(int) error { return errors.New("store unavailable") }

		requireServerError(t, f, f.delete(t, c.clientId, bearer(c.token)))
		if f.store.removalCount() != 1 {
			t.Fatalf("removals = %d, want 1", f.store.removalCount())
		}
		requireUnchanged(t, f, before)
		requireRevoked(t, f)
		// The store error is logged by its type only (DW-614).
		if logs := f.logs.String(); !strings.Contains(logs, "errorType=*errors.errorString") || strings.Contains(logs, "store unavailable") {
			t.Fatalf("the failure was not logged by its type alone: %s", logs)
		}
	})
	t.Run("the cascade fails", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.revoker.failure = errors.New("refresh tokens: store unavailable")

		r := f.delete(t, c.clientId, bearer(c.token))
		if r.status != http.StatusInternalServerError || r.raw != serverErrorBody {
			t.Fatalf("status = %d, body %q, want 500", r.status, r.raw)
		}
		requireDeleted(t, f, c.clientId)
		requireRevoked(t, f, c.clientId)
		if strings.Contains(f.logs.String(), "level=ERROR") {
			t.Fatalf("the handler logged the cascade failure the revoker logs: %s", f.logs.String())
		}
	})
	t.Run("no grant revoker", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{withoutRevoker: true})
		c := f.registerClient(t, secretClientMetadata)
		before := f.registration(t, c.clientId)

		requireUnauthorized(t, f.delete(t, c.clientId, nil), "Bearer")
		requireUnauthorized(t, f.delete(t, c.clientId, bearer("wrong")), `Bearer error="invalid_token"`)
		if strings.Contains(f.logs.String(), "level=ERROR") {
			t.Fatalf("an unauthenticated request reached the revoker check: %s", f.logs.String())
		}

		requireServerError(t, f, f.delete(t, c.clientId, bearer(c.token)))
		if f.store.removalCount() != 0 {
			t.Fatal("the registration was removed")
		}
		requireUnchanged(t, f, before)
	})
}
