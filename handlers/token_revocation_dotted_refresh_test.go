// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// dottedRefreshHandle is a refresh token handle containing a ".", as a host
// may write or migrate one.
const dottedRefreshHandle = "host.written.refresh"

// lookupRefreshTokens is a refresh token store double that answers lookups
// only and records them; any other method panics through the nil embedded
// interface.
type lookupRefreshTokens struct {
	storage.RefreshTokenStore
	token   *storage_models.RefreshToken
	err     error
	lookups []string
}

func (s *lookupRefreshTokens) GetRefreshToken(_ context.Context, handle string) (*storage_models.RefreshToken, error) {
	s.lookups = append(s.lookups, handle)
	if s.err != nil {
		return nil, s.err
	}
	if s.token == nil {
		return nil, storage.ErrNotFound
	}
	copied := *s.token
	return &copied, nil
}

func refreshTokenOf(clientId string) *storage_models.RefreshToken {
	return &storage_models.RefreshToken{ClientId: clientId}
}

func dottedRevocationResult(token string, hint string) *validators_models.TokenRevocationRequestValidationResult {
	result := validRevocationResult(hint)
	result.Token = token
	return result
}

func dottedRevocationRequest(token string, hint string) *http.Request {
	body := url.Values{"token": {token}}
	if hint != "" {
		body.Set("token_type_hint", hint)
	}
	return revocationRequest(http.MethodPost, "", body.Encode())
}

func requireUnsupportedTokenType(t *testing.T, out revocationRun) {
	t.Helper()
	if out.err != nil {
		t.Fatalf("Process error = %v", out.err)
	}
	if out.recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", out.recorder.Code)
	}
	if got := decodeRevocationError(t, out.recorder)["error"]; got != wicket.RevocationErrorsUnsupportedTokenType.Error() {
		t.Fatalf("error = %v, want unsupported_token_type", got)
	}
	if out.generator.called {
		t.Fatal("a refused token reached revocation")
	}
}

// The requesting client's own refresh token whose handle contains a "." is
// revoked through the generator with the refresh_token hint, whether the
// request named that hint or none.
func TestTokenRevocationHandlerRevokesOwnDottedRefreshToken(t *testing.T) {
	t.Parallel()

	for name, hint := range map[string]string{
		"without hint":            "",
		"with refresh_token hint": wicket.TokenTypeHintsRefreshToken,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refreshTokens := &lookupRefreshTokens{token: refreshTokenOf(revocationClient().ClientId)}
			validation := dottedRevocationResult(dottedRefreshHandle, hint)
			out := runRevocationWith(dottedRevocationRequest(dottedRefreshHandle, hint), revocationSetup{
				clientResult:  authenticatedRevocationClient(),
				validator:     &fakeRevocationRequestValidator{result: validation},
				refreshTokens: refreshTokens,
			})
			if out.err != nil {
				t.Fatalf("Process error = %v", out.err)
			}
			if out.recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body %q", out.recorder.Code, out.recorder.Body.String())
			}
			if got := out.recorder.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if len(refreshTokens.lookups) != 1 || refreshTokens.lookups[0] != dottedRefreshHandle {
				t.Fatalf("refresh token lookups = %v, want one of the handle", refreshTokens.lookups)
			}
			if !out.generator.called {
				t.Fatal("the refresh token was not revoked through the generator")
			}
			received := out.generator.received
			if received.TokenTypeHint != wicket.TokenTypeHintsRefreshToken {
				t.Fatalf("generator hint = %q, want refresh_token", received.TokenTypeHint)
			}
			if received.Token != dottedRefreshHandle || received.Client != validation.Client {
				t.Fatalf("generator got token %q client %v, want the request's", received.Token, received.Client)
			}
			if validation.TokenTypeHint != hint {
				t.Fatalf("the validation result's hint was changed to %q", validation.TokenTypeHint)
			}
		})
	}
}

func TestTokenRevocationHandlerRefusesDottedTokenWithoutRevoking(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		hint        string
		store       *lookupRefreshTokens
		wantLookups int
	}{
		"own refresh token with access_token hint": {
			hint:        wicket.TokenTypeHintsAccessToken,
			store:       &lookupRefreshTokens{token: refreshTokenOf(revocationClient().ClientId)},
			wantLookups: 0,
		},
		"another client's refresh token without hint": {
			store:       &lookupRefreshTokens{token: refreshTokenOf("other.client")},
			wantLookups: 1,
		},
		"another client's refresh token with refresh_token hint": {
			hint:        wicket.TokenTypeHintsRefreshToken,
			store:       &lookupRefreshTokens{token: refreshTokenOf("other.client")},
			wantLookups: 1,
		},
		"another client's refresh token with access_token hint": {
			hint:        wicket.TokenTypeHintsAccessToken,
			store:       &lookupRefreshTokens{token: refreshTokenOf("other.client")},
			wantLookups: 0,
		},
		"no refresh token without hint": {
			store:       &lookupRefreshTokens{},
			wantLookups: 1,
		},
		"no refresh token with refresh_token hint": {
			hint:        wicket.TokenTypeHintsRefreshToken,
			store:       &lookupRefreshTokens{},
			wantLookups: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := runRevocationWith(dottedRevocationRequest(dottedRefreshHandle, tt.hint), revocationSetup{
				clientResult:  authenticatedRevocationClient(),
				validator:     &fakeRevocationRequestValidator{result: dottedRevocationResult(dottedRefreshHandle, tt.hint)},
				refreshTokens: tt.store,
			})
			requireUnsupportedTokenType(t, out)
			if len(tt.store.lookups) != tt.wantLookups {
				t.Fatalf("refresh token lookups = %d, want %d", len(tt.store.lookups), tt.wantLookups)
			}
		})
	}
}

// Another client's dotted refresh token is answered exactly as a dotted
// string no store holds, so the answer does not reveal that it exists.
func TestTokenRevocationHandlerOtherClientsDottedRefreshTokenAnswersAsUnknown(t *testing.T) {
	t.Parallel()

	run := func(store *lookupRefreshTokens) revocationRun {
		return runRevocationWith(dottedRevocationRequest(dottedRefreshHandle, ""), revocationSetup{
			clientResult:  authenticatedRevocationClient(),
			validator:     &fakeRevocationRequestValidator{result: dottedRevocationResult(dottedRefreshHandle, "")},
			refreshTokens: store,
		})
	}
	others := run(&lookupRefreshTokens{token: refreshTokenOf("other.client")})
	unknown := run(&lookupRefreshTokens{})
	requireUnsupportedTokenType(t, others)
	requireUnsupportedTokenType(t, unknown)
	if others.recorder.Body.String() != unknown.recorder.Body.String() {
		t.Fatalf("body = %q, want %q as for an unknown token", others.recorder.Body.String(), unknown.recorder.Body.String())
	}
}

func TestTokenRevocationHandlerDottedRefreshLookupFailureSurfaces(t *testing.T) {
	t.Parallel()

	storeErr := errors.New("refresh token store unavailable")
	for name, hint := range map[string]string{
		"without hint":            "",
		"with refresh_token hint": wicket.TokenTypeHintsRefreshToken,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := runRevocationWith(dottedRevocationRequest(dottedRefreshHandle, hint), revocationSetup{
				clientResult:  authenticatedRevocationClient(),
				validator:     &fakeRevocationRequestValidator{result: dottedRevocationResult(dottedRefreshHandle, hint)},
				refreshTokens: &lookupRefreshTokens{err: storeErr},
			})
			if !errors.Is(out.err, storeErr) {
				t.Fatalf("Process error = %v, want the store failure", out.err)
			}
			if out.generator.called {
				t.Fatal("a failed lookup reached revocation")
			}
		})
	}
}

func TestTokenRevocationHandlerDottedRefreshRevocationFailureSurfaces(t *testing.T) {
	t.Parallel()

	revokeErr := errors.New("revocation failed")
	out := runRevocationWith(dottedRevocationRequest(dottedRefreshHandle, ""), revocationSetup{
		clientResult:  authenticatedRevocationClient(),
		validator:     &fakeRevocationRequestValidator{result: dottedRevocationResult(dottedRefreshHandle, "")},
		generator:     &fakeRevocationResponseGenerator{err: revokeErr},
		refreshTokens: &lookupRefreshTokens{token: refreshTokenOf(revocationClient().ClientId)},
	})
	if !errors.Is(out.err, revokeErr) {
		t.Fatalf("Process error = %v, want the revocation failure", out.err)
	}
}

// Without a refresh token store every token containing a "." is refused.
func TestTokenRevocationHandlerWithoutRefreshStoreRefusesDottedToken(t *testing.T) {
	t.Parallel()

	for name, hint := range map[string]string{
		"without hint":            "",
		"with refresh_token hint": wicket.TokenTypeHintsRefreshToken,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := runRevocationWith(dottedRevocationRequest(dottedRefreshHandle, hint), revocationSetup{
				clientResult: authenticatedRevocationClient(),
				validator:    &fakeRevocationRequestValidator{result: dottedRevocationResult(dottedRefreshHandle, hint)},
			})
			requireUnsupportedTokenType(t, out)
		})
	}
}

// A token without a "." never reaches the refresh token lookup: it goes to
// the generator with the request's hint, as before.
func TestTokenRevocationHandlerUndottedTokenSkipsRefreshLookup(t *testing.T) {
	t.Parallel()

	refreshTokens := &lookupRefreshTokens{token: refreshTokenOf(revocationClient().ClientId)}
	out := runRevocationWith(dottedRevocationRequest("opaque", ""), revocationSetup{
		clientResult:  authenticatedRevocationClient(),
		validator:     &fakeRevocationRequestValidator{result: validRevocationResult("")},
		refreshTokens: refreshTokens,
	})
	if out.err != nil || out.recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, error = %v, want 200", out.recorder.Code, out.err)
	}
	if len(refreshTokens.lookups) != 0 {
		t.Fatalf("refresh token lookups = %v, want none", refreshTokens.lookups)
	}
	if out.generator.received.TokenTypeHint != "" {
		t.Fatalf("generator hint = %q, want the request's empty hint", out.generator.received.TokenTypeHint)
	}
}
