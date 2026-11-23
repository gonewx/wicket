// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

var consentTestNow = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

type consentTestClock struct{ now time.Time }

func (c consentTestClock) Now() time.Time { return c.now }

// faultyConsentStore wraps a store and injects errors per method.
type faultyConsentStore struct {
	storage.UserConsentStore
	getErr     error
	storeErr   error
	removeErr  error
	removed    int
	stored     int
	getCalled  int
	lastStored *storage_models.Consent
}

func (s *faultyConsentStore) GetUserConsent(ctx context.Context, subjectId, clientId string) (*storage_models.Consent, error) {
	s.getCalled++
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.UserConsentStore.GetUserConsent(ctx, subjectId, clientId)
}

func (s *faultyConsentStore) StoreUserConsent(ctx context.Context, consent *storage_models.Consent) error {
	s.stored++
	s.lastStored = consent
	if s.storeErr != nil {
		return s.storeErr
	}
	return s.UserConsentStore.StoreUserConsent(ctx, consent)
}

func (s *faultyConsentStore) RemoveUserConsent(ctx context.Context, subjectId, clientId string) error {
	s.removed++
	if s.removeErr != nil {
		return s.removeErr
	}
	return s.UserConsentStore.RemoveUserConsent(ctx, subjectId, clientId)
}

func consentSubject(sub string) *claims.ClaimsPrincipal {
	var list []*claims.Claim
	if sub != "" {
		list = append(list, claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(sub)))
	}
	identity := claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims(list))
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(identity))
}

func consentClient() *storage_models.Client {
	return &storage_models.Client{ClientId: "client", RequireConsent: true, AllowRememberConsent: true}
}

func scopes(raw ...string) []*validators_models.ParsedScopeValue {
	out := make([]*validators_models.ParsedScopeValue, 0, len(raw))
	for _, r := range raw {
		out = append(out, &validators_models.ParsedScopeValue{RawValue: r, ParsedName: r})
	}
	return out
}

func newConsentFixture(t *testing.T, stored []string, expiration *time.Time) (*faultyConsentStore, ConsentService) {
	t.Helper()
	store := &faultyConsentStore{UserConsentStore: storage_impl.NewUserConsentStore()}
	if stored != nil {
		if err := store.UserConsentStore.StoreUserConsent(context.Background(), &storage_models.Consent{
			SubjectId: "bob", ClientId: "client", Scopes: stored, CreationTime: consentTestNow.Add(-time.Hour), Expiration: expiration,
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	return store, NewConsentService(store, consentTestClock{now: consentTestNow})
}

func timePtr(t time.Time) *time.Time { return &t }

func TestConsentServiceRequiresConsent(t *testing.T) {
	ctx := context.Background()

	t.Run("remembered consent covers request", func(t *testing.T) {
		_, svc := newConsentFixture(t, []string{"openid", "api2"}, nil)
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if err != nil || got {
			t.Fatalf("RequiresConsent = (%v, %v), want (false, nil)", got, err)
		}
	})
	t.Run("request exceeds remembered scopes", func(t *testing.T) {
		_, svc := newConsentFixture(t, []string{"openid", "api2"}, nil)
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid", "profile"))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
	})
	t.Run("expired record is required and removed", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid"}, timePtr(consentTestNow.Add(-time.Second)))
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
		if _, err := store.UserConsentStore.GetUserConsent(ctx, "bob", "client"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired consent not removed: %v", err)
		}
	})
	t.Run("expired record removal failure is ignored", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid"}, timePtr(consentTestNow.Add(-time.Second)))
		store.removeErr = errors.New("remove failed")
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
		if store.removed != 1 {
			t.Fatalf("remove calls = %d, want 1", store.removed)
		}
	})
	t.Run("expiration equal to now is still valid", func(t *testing.T) {
		_, svc := newConsentFixture(t, []string{"openid"}, timePtr(consentTestNow))
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if err != nil || got {
			t.Fatalf("RequiresConsent = (%v, %v), want (false, nil)", got, err)
		}
	})
	t.Run("no record", func(t *testing.T) {
		_, svc := newConsentFixture(t, nil, nil)
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
	})
	t.Run("store failure propagates", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid"}, nil)
		want := errors.New("backend down")
		store.getErr = want
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if !errors.Is(err, want) || got {
			t.Fatalf("RequiresConsent = (%v, %v), want (false, %v)", got, err, want)
		}
	})
	t.Run("offline_access always requires consent", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid", wicket.StandardScopesOfflineAccess}, nil)
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid", wicket.StandardScopesOfflineAccess))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
		if store.getCalled != 0 {
			t.Fatalf("store consulted %d times, want 0", store.getCalled)
		}
	})
	t.Run("parameterized scope always requires consent", func(t *testing.T) {
		_, svc := newConsentFixture(t, []string{"transaction:123"}, nil)
		parsed := []*validators_models.ParsedScopeValue{{RawValue: "transaction:123", ParsedName: "transaction", ParsedParameter: "123"}}
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), parsed)
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
	})
	t.Run("scope with parameter but unsplit name requires consent", func(t *testing.T) {
		for name, parsedName := range map[string]string{"name equals raw": "transaction:123", "empty name": ""} {
			_, svc := newConsentFixture(t, []string{"transaction:123"}, nil)
			parsed := []*validators_models.ParsedScopeValue{{RawValue: "transaction:123", ParsedName: parsedName, ParsedParameter: "123"}}
			got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), parsed)
			if err != nil || !got {
				t.Fatalf("%s: RequiresConsent = (%v, %v), want (true, nil)", name, got, err)
			}
		}
	})
	t.Run("no scopes", func(t *testing.T) {
		for _, allow := range []bool{true, false} {
			_, svc := newConsentFixture(t, nil, nil)
			client := consentClient()
			client.AllowRememberConsent = allow
			got, err := svc.RequiresConsent(ctx, consentSubject("bob"), client, nil)
			if err != nil || got {
				t.Fatalf("AllowRemember=%v: RequiresConsent = (%v, %v), want (false, nil)", allow, got, err)
			}
		}
	})
	t.Run("remember not allowed", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid"}, nil)
		client := consentClient()
		client.AllowRememberConsent = false
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), client, scopes("openid"))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
		if store.getCalled != 0 {
			t.Fatalf("store consulted %d times, want 0", store.getCalled)
		}
	})
	t.Run("client does not require consent", func(t *testing.T) {
		_, svc := newConsentFixture(t, nil, nil)
		client := consentClient()
		client.RequireConsent = false
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), client, scopes("openid"))
		if err != nil || got {
			t.Fatalf("RequiresConsent = (%v, %v), want (false, nil)", got, err)
		}
	})
	t.Run("nil client", func(t *testing.T) {
		_, svc := newConsentFixture(t, nil, nil)
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), nil, scopes("openid"))
		if err != nil || got {
			t.Fatalf("RequiresConsent = (%v, %v), want (false, nil)", got, err)
		}
	})
	t.Run("missing subject", func(t *testing.T) {
		for name, subject := range map[string]*claims.ClaimsPrincipal{"nil": nil, "no sub": consentSubject("")} {
			_, svc := newConsentFixture(t, []string{"openid"}, nil)
			got, err := svc.RequiresConsent(ctx, subject, consentClient(), scopes("openid"))
			if err != nil || !got {
				t.Fatalf("%s: RequiresConsent = (%v, %v), want (true, nil)", name, got, err)
			}
		}
	})
	t.Run("nil store", func(t *testing.T) {
		svc := NewConsentService(nil, consentTestClock{now: consentTestNow})
		got, err := svc.RequiresConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid"))
		if err != nil || !got {
			t.Fatalf("RequiresConsent = (%v, %v), want (true, nil)", got, err)
		}
	})
}

func TestConsentServiceUpdateConsent(t *testing.T) {
	ctx := context.Background()

	t.Run("stores with lifetime", func(t *testing.T) {
		store, svc := newConsentFixture(t, nil, nil)
		client := consentClient()
		lifetime := 300
		client.ConsentLifetime = &lifetime
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), client, scopes("openid", "api2")); err != nil {
			t.Fatalf("UpdateConsent: %v", err)
		}
		got, err := store.UserConsentStore.GetUserConsent(ctx, "bob", "client")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if !slices.Equal(got.Scopes, []string{"openid", "api2"}) {
			t.Fatalf("Scopes = %v", got.Scopes)
		}
		if !got.CreationTime.Equal(consentTestNow) {
			t.Fatalf("CreationTime = %v, want %v", got.CreationTime, consentTestNow)
		}
		if got.Expiration == nil || !got.Expiration.Equal(consentTestNow.Add(300*time.Second)) {
			t.Fatalf("Expiration = %v, want creation+300s", got.Expiration)
		}
	})
	t.Run("stores without lifetime", func(t *testing.T) {
		store, svc := newConsentFixture(t, nil, nil)
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid")); err != nil {
			t.Fatalf("UpdateConsent: %v", err)
		}
		got, err := store.UserConsentStore.GetUserConsent(ctx, "bob", "client")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Expiration != nil {
			t.Fatalf("Expiration = %v, want nil", got.Expiration)
		}
	})
	t.Run("does not alias previously read record", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid", "api2"}, nil)
		before, _ := store.UserConsentStore.GetUserConsent(ctx, "bob", "client")
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), consentClient(), scopes("profile")); err != nil {
			t.Fatalf("UpdateConsent: %v", err)
		}
		if !slices.Equal(before.Scopes, []string{"openid", "api2"}) {
			t.Fatalf("previous record mutated: %v", before.Scopes)
		}
	})
	t.Run("empty scopes remove record", func(t *testing.T) {
		store, svc := newConsentFixture(t, []string{"openid"}, nil)
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), consentClient(), nil); err != nil {
			t.Fatalf("UpdateConsent: %v", err)
		}
		if _, err := store.UserConsentStore.GetUserConsent(ctx, "bob", "client"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("consent not removed: %v", err)
		}
	})
	t.Run("store errors propagate", func(t *testing.T) {
		want := errors.New("backend down")
		store, svc := newConsentFixture(t, nil, nil)
		store.removeErr = want
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), consentClient(), nil); !errors.Is(err, want) {
			t.Fatalf("remove error = %v, want %v", err, want)
		}
		store.storeErr = want
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid")); !errors.Is(err, want) {
			t.Fatalf("store error = %v, want %v", err, want)
		}
	})
	t.Run("remember not allowed leaves store untouched", func(t *testing.T) {
		store, svc := newConsentFixture(t, nil, nil)
		client := consentClient()
		client.AllowRememberConsent = false
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), client, scopes("openid")); err != nil {
			t.Fatalf("UpdateConsent: %v", err)
		}
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), client, nil); err != nil {
			t.Fatalf("UpdateConsent(empty): %v", err)
		}
		if store.stored != 0 || store.removed != 0 {
			t.Fatalf("store touched: stored=%d removed=%d", store.stored, store.removed)
		}
	})
	t.Run("nil client", func(t *testing.T) {
		store, svc := newConsentFixture(t, nil, nil)
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), nil, scopes("openid")); err != nil {
			t.Fatalf("UpdateConsent: %v", err)
		}
		if store.stored != 0 {
			t.Fatalf("store touched")
		}
	})
	t.Run("missing subject", func(t *testing.T) {
		for name, subject := range map[string]*claims.ClaimsPrincipal{"nil": nil, "no sub": consentSubject("")} {
			_, svc := newConsentFixture(t, nil, nil)
			if err := svc.UpdateConsent(ctx, subject, consentClient(), scopes("openid")); !errors.Is(err, wicket.ArgumentNullException) {
				t.Fatalf("%s: UpdateConsent = %v, want ArgumentNullException", name, err)
			}
		}
	})
	t.Run("nil store", func(t *testing.T) {
		svc := NewConsentService(nil, consentTestClock{now: consentTestNow})
		if err := svc.UpdateConsent(ctx, consentSubject("bob"), consentClient(), scopes("openid")); err == nil {
			t.Fatalf("UpdateConsent with nil store = nil, want error")
		}
	})
}
