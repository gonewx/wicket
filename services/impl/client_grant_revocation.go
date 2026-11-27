// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/storage"
)

// ClientGrantRevoker removes what a deleted client left behind in the
// stores: its authorization codes, refresh tokens, reference tokens, user
// consents and persisted grants, in that order. Grants of other clients are
// not touched.
//
// The client configuration endpoint calls it once the registration of a
// client has been deleted. When that cascade fails, the registration stays
// deleted and the client's credentials are already refused (the stores
// reload the client on every redemption and introspection); the leftover
// records are removed by calling Revoke again with the client id, which a
// host may do directly. Every removal is idempotent, so a retry only repeats
// what already succeeded.
type ClientGrantRevoker struct {
	codes     storage.AuthorizationCodeStore
	refresh   storage.RefreshTokenStore
	reference storage.ReferenceTokenStore
	consents  storage.UserConsentStore
	persisted storage.PersistedGrantStore
	logger    *slog.Logger
}

// NewClientGrantRevoker returns a revoker over the given stores. A nil store
// is skipped.
func NewClientGrantRevoker(
	codes storage.AuthorizationCodeStore,
	refresh storage.RefreshTokenStore,
	reference storage.ReferenceTokenStore,
	consents storage.UserConsentStore,
	persisted storage.PersistedGrantStore,
	logger *slog.Logger,
) *ClientGrantRevoker {
	return &ClientGrantRevoker{codes: codes, refresh: refresh, reference: reference, consents: consents, persisted: persisted, logger: logger}
}

// Revoke removes the grants of clientId from every store. Each store is
// asked once whatever the others report; the failures are joined, logged as
// one error and returned. The removals are not cancelled with ctx. An empty
// clientId removes nothing. Calling Revoke again is safe.
func (r *ClientGrantRevoker) Revoke(ctx context.Context, clientId string) error {
	if r == nil || clientId == "" {
		return nil
	}

	// A deletion whose caller goes away must not leave the cascade half
	// done: the removals keep the request's values but not its cancellation.
	ctx = context.WithoutCancel(ctx)

	// A count of -1 marks a store the revoker was not given.
	codes, refresh, reference, consents := -1, -1, -1, -1
	var errs []error
	var failures []string
	// fail records the failure of store, whose error the caller already
	// redacted as storeerr.Wrap(store, err): it reads "<store>: <type of the
	// store's error>" and unwraps to the store's error.
	fail := func(store string, redacted error) {
		errs = append(errs, redacted)
		failures = append(failures, fmt.Sprintf("%s (%s)", store, storeerr.Type(redacted)))
	}
	if r.codes != nil {
		n, err := r.codes.RemoveAuthorizationCodesByClient(ctx, clientId)
		codes = n
		if err != nil {
			fail("authorization codes", storeerr.Wrap("authorization codes", err))
		}
	}
	if r.refresh != nil {
		n, err := r.refresh.RemoveRefreshTokensByClient(ctx, clientId)
		refresh = n
		if err != nil {
			fail("refresh tokens", storeerr.Wrap("refresh tokens", err))
		}
	}
	if r.reference != nil {
		n, err := r.reference.RemoveReferenceTokensByClient(ctx, clientId)
		reference = n
		if err != nil {
			fail("reference tokens", storeerr.Wrap("reference tokens", err))
		}
	}
	if r.consents != nil {
		n, err := r.consents.RemoveUserConsentsByClient(ctx, clientId)
		consents = n
		if err != nil {
			fail("user consents", storeerr.Wrap("user consents", err))
		}
	}
	if r.persisted != nil {
		if err := r.persisted.RemoveAll(ctx, &storage.PersistedGrantFilter{ClientId: clientId}); err != nil {
			fail("persisted grants", storeerr.Wrap("persisted grants", err))
		}
	}

	err := errors.Join(errs...)
	if r.logger == nil {
		return err
	}
	attrs := []any{
		slog.String("client_id", clientId),
		slog.Int("authorizationCodes", codes),
		slog.Int("refreshTokens", refresh),
		slog.Int("referenceTokens", reference),
		slog.Int("userConsents", consents),
	}
	if err != nil {
		// Only the failing stores and their error types are logged: a store's
		// error text may repeat data other than the client id.
		r.logger.ErrorContext(ctx, "Revoking the grants of a deleted client failed",
			append(attrs, slog.String("failures", strings.Join(failures, ", ")))...)
		return err
	}
	r.logger.InfoContext(ctx, "Revoked the grants of a deleted client", attrs...)
	return nil
}
