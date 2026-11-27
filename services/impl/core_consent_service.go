// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// ConsentService decides whether an authorization request needs an explicit
// consent decision and remembers the user's decision in the consent store.
// The decision order follows the upstream reference consent service.
type ConsentService struct {
	store storage.UserConsentStore
	clock services.SystemClock
}

// NewConsentService builds a ConsentService over the remembered-consent store
// and the system clock. A nil store makes RequiresConsent always ask for
// consent and UpdateConsent fail for a remember-capable client.
func NewConsentService(store storage.UserConsentStore, clock services.SystemClock) ConsentService {
	return ConsentService{store: store, clock: clock}
}

// consentSubjectId returns the subject identifier of the principal, or "" when
// the principal is nil or carries no string sub claim.
func consentSubjectId(subject *claims.ClaimsPrincipal) string {
	if subject == nil {
		return ""
	}
	claim := subject.FindFirst(wicket.JwtClaimTypesSubject)
	if claim == nil {
		return ""
	}
	value, _ := claim.Value.(string)
	return value
}

func (s ConsentService) now() time.Time {
	if s.clock == nil {
		return time.Now().UTC()
	}
	return s.clock.Now().UTC()
}

// RequiresConsent reports whether an explicit consent decision is required for the
// requested scopes. A client that does not require consent, or a request without
// scopes, never needs one. Otherwise a remembered consent satisfies the request
// only when the client allows remembering, no offline_access or parameterized
// scope is requested, the remembered record has not expired (an Expiration equal
// to now is still valid) and its scopes cover every requested scope. An expired
// record is removed on a best-effort basis. A store failure other than
// storage.ErrNotFound is returned as (false, err).
func (s ConsentService) RequiresConsent(ctx context.Context, subject *claims.ClaimsPrincipal, client *storage_models.Client, parsedScopes []*validators_models.ParsedScopeValue) (bool, error) {
	if client == nil {
		return false, nil
	}
	if !client.RequireConsent {
		return false, nil
	}
	if len(parsedScopes) == 0 {
		return false, nil
	}
	if !client.AllowRememberConsent {
		return true, nil
	}
	for _, scope := range parsedScopes {
		if scope == nil {
			continue
		}
		if scope.ParsedName == wicket.StandardScopesOfflineAccess {
			return true, nil
		}
		if scope.ParsedParameter != "" || (scope.ParsedName != "" && scope.ParsedName != scope.RawValue) {
			return true, nil
		}
	}
	subjectId := consentSubjectId(subject)
	if subjectId == "" || s.store == nil {
		return true, nil
	}
	consent, err := s.store.GetUserConsent(ctx, subjectId, client.ClientId)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return true, nil
		}
		return false, storeerr.Wrap("read user consent", err)
	}
	if consent == nil {
		return true, nil
	}
	if consent.Expiration != nil && s.now().After(*consent.Expiration) {
		// a failed cleanup does not fail the authorization: consent is asked
		// again either way and RemoveExpired reclaims the leftover record.
		_ = s.store.RemoveUserConsent(ctx, subjectId, client.ClientId)
		return true, nil
	}
	for _, scope := range parsedScopes {
		if scope == nil {
			continue
		}
		if !slices.Contains(consent.Scopes, scope.RawValue) {
			return true, nil
		}
	}
	return false, nil
}

// UpdateConsent persists (or, for an empty scope list, removes) the remembered
// consent decision of subject for client. A client that does not allow
// remembering consent leaves the store untouched. The stored record expires
// ConsentLifetime seconds after creation when the client sets a lifetime.
func (s ConsentService) UpdateConsent(ctx context.Context, subject *claims.ClaimsPrincipal, client *storage_models.Client, parsedScopes []*validators_models.ParsedScopeValue) error {
	if client == nil || !client.AllowRememberConsent {
		return nil
	}
	subjectId := consentSubjectId(subject)
	if subjectId == "" {
		return fmt.Errorf("update consent: subject: %w", wicket.ArgumentNullException)
	}
	if s.store == nil {
		return errors.New("update consent: user consent store is not configured")
	}
	if len(parsedScopes) == 0 {
		err := s.store.RemoveUserConsent(ctx, subjectId, client.ClientId)
		return storeerr.Wrap("update consent: remove user consent", err)
	}
	scopes := make([]string, 0, len(parsedScopes))
	for _, scope := range parsedScopes {
		if scope == nil {
			continue
		}
		scopes = append(scopes, scope.RawValue)
	}
	creation := s.now()
	consent := &storage_models.Consent{
		SubjectId:    subjectId,
		ClientId:     client.ClientId,
		Scopes:       scopes,
		CreationTime: creation,
	}
	if client.ConsentLifetime != nil {
		expiration := creation.Add(time.Duration(*client.ConsentLifetime) * time.Second)
		consent.Expiration = &expiration
	}
	err := s.store.StoreUserConsent(ctx, consent)
	return storeerr.Wrap("update consent: store user consent", err)
}

func (ConsentService) GrantConsent(*messages.AuthorizationRequest, *messages.ConsentResponse, string) error {
	return nil
}
func (ConsentService) DenyAuthorization(*messages.AuthorizationRequest, string) error { return nil }
