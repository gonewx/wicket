// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// RunReferenceTokenStoreSuite runs the conformance suite for a
// storage.ReferenceTokenStore. newStore must return a fresh empty store on
// each call.
func RunReferenceTokenStoreSuite(t *testing.T, newStore func() storage.ReferenceTokenStore, opts ...Option) {
	t.Helper()
	cfg := newOptions(opts)

	mustCase(t, "ContextCancellationReadMiss", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		_, err := store.GetReferenceToken(cancelledContext(), "missing")
		assertCancellationReadMiss(t, err)
	})
	mustCase(t, "ContextCancellationWrite", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		token := newReferenceToken("client-a")
		err := store.StoreReferenceToken(cancelledContext(), "handle-1", token)
		assertCancellationWrite(t, err, func() error {
			_, getErr := store.GetReferenceToken(context.Background(), "handle-1")
			return getErr
		})
	})
	mustCase(t, "MissingReadReturnsSentinel", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		got, err := store.GetReferenceToken(context.Background(), "missing")
		if got != nil {
			t.Fatalf("Get(missing) = %v, want nil record with sentinel", got)
		}
		expectNotFound(t, err)
	})
	mustCase(t, "DuplicateHandleRejected", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		first := newReferenceToken("client-a")
		if err := store.StoreReferenceToken(context.Background(), "handle-1", first); err != nil {
			t.Fatalf("first store: %v", err)
		}
		second := newReferenceToken("client-b")
		if err := store.StoreReferenceToken(context.Background(), "handle-1", second); !errors.Is(err, storage.ErrDuplicateHandle) {
			t.Fatalf("second store error = %v, want ErrDuplicateHandle", err)
		}
		got, err := store.GetReferenceToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("Get after collision: %v", err)
		}
		if got.ClientId != "client-a" {
			t.Fatalf("stored ClientId = %q, want original %q", got.ClientId, "client-a")
		}
	})
	mustCase(t, "ExpiredRecordStillReadable", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		token := newReferenceToken("client-a")
		token.CreationTime = fixedExpired
		token.Lifetime = 60
		if err := store.StoreReferenceToken(context.Background(), "handle-1", token); err != nil {
			t.Fatalf("store: %v", err)
		}
		got, err := store.GetReferenceToken(context.Background(), "handle-1")
		if err != nil {
			t.Fatalf("expired token not readable: %v", err)
		}
		if got == nil || got.ClientId != "client-a" {
			t.Fatalf("Get(expired) = %v, want the stored token", got)
		}
	})
	mustCase(t, "RemoveExpiredReclaimsExactly", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		expired := newReferenceToken("client-a")
		expired.CreationTime = fixedExpired
		expired.Lifetime = 60
		alive := newReferenceToken("client-b")
		alive.CreationTime = fixedAlive
		alive.Lifetime = 3600
		boundary := newReferenceToken("client-c")
		boundary.CreationTime = fixedNow.Add(-60 * time.Second)
		boundary.Lifetime = 60
		for _, tok := range []*models.Token{expired, alive, boundary} {
			if err := store.StoreReferenceToken(context.Background(), tok.ClientId, tok); err != nil {
				t.Fatalf("store: %v", err)
			}
		}
		count, err := store.RemoveExpired(context.Background(), fixedNow)
		if err != nil {
			t.Fatalf("RemoveExpired: %v", err)
		}
		if count != 1 {
			t.Fatalf("RemoveExpired count = %d, want 1", count)
		}
		if _, err := store.GetReferenceToken(context.Background(), "client-a"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("expired token still present: %v", err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "client-b"); err != nil {
			t.Fatalf("alive token removed: %v", err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "client-c"); err != nil {
			t.Fatalf("boundary token removed: %v", err)
		}
	})
	// Derived from: https://www.rfc-editor.org/rfc/rfc7009 (revocation).
	// Batch revocation targets a subject/client pair; tokens for other
	// clients must survive. The suite exercises the pair matching with an
	// empty subject, the only value expressible through the shared model
	// without a principal (the model derives SubjectId from claims).
	mustCase(t, "RemoveReferenceTokensRevokesPair", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for _, pair := range []struct {
			handle string
			token  *models.Token
		}{
			{"h1", newReferenceToken("client-a")},
			{"h2", newReferenceToken("client-a")},
			{"h3", newReferenceToken("client-b")},
		} {
			if err := store.StoreReferenceToken(context.Background(), pair.handle, pair.token); err != nil {
				t.Fatalf("store: %v", err)
			}
		}
		// Revoking an unknown subject/client pair changes nothing.
		if err := store.RemoveReferenceTokens(context.Background(), "absent-subject", "client-a"); err != nil {
			t.Fatalf("RemoveReferenceTokens: %v", err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "h1"); err != nil {
			t.Fatalf("token revoked despite subject mismatch: %v", err)
		}
		// Revoking the stored pair removes exactly that client's tokens.
		if err := store.RemoveReferenceTokens(context.Background(), "", "client-a"); err != nil {
			t.Fatalf("RemoveReferenceTokens: %v", err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "h1"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("matching token still present: %v", err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "h2"); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("matching token still present: %v", err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "h3"); err != nil {
			t.Fatalf("other client token revoked: %v", err)
		}
	})
	mustCase(t, "NoBackgroundGoroutines", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.ReferenceTokenStore) {
			_ = store.StoreReferenceToken(context.Background(), "handle-1", newReferenceToken("client-a"))
			_, _ = store.GetReferenceToken(context.Background(), "handle-1")
			_, _ = store.RemoveExpired(context.Background(), fixedNow)
			_ = store.RemoveReferenceToken(context.Background(), "handle-1")
		})
	})
	mustCase(t, "RemoveByClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for handle, clientId := range map[string]string{"a-1": "client-a", "a-2": "client-a", "b-1": "client-b"} {
			if err := store.StoreReferenceToken(context.Background(), handle, newReferenceToken(clientId)); err != nil {
				t.Fatalf("store %s: %v", handle, err)
			}
		}
		count, err := store.RemoveReferenceTokensByClient(context.Background(), "client-a")
		expectRemovedCount(t, count, err, 2)
		for _, handle := range []string{"a-1", "a-2"} {
			_, err := store.GetReferenceToken(context.Background(), handle)
			expectNotFound(t, err)
		}
		if _, err := store.GetReferenceToken(context.Background(), "b-1"); err != nil {
			t.Fatalf("other client token removed: %v", err)
		}
		count, err = store.RemoveReferenceTokensByClient(context.Background(), "client-a")
		expectRemovedCount(t, count, err, 0)
	})
	// The session of a reference token is its sid claim, read through
	// Token.SessionId(); the suite builds the tokens with that claim.
	mustCase(t, "RemoveBySessionIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for handle, sessionId := range map[string]string{"s1-1": "session-1", "s1-2": "session-1", "s2-1": "session-2", "none": ""} {
			if err := store.StoreReferenceToken(context.Background(), handle, newSessionReferenceToken("client-a", sessionId)); err != nil {
				t.Fatalf("store %s: %v", handle, err)
			}
		}
		count, err := store.RemoveReferenceTokensBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 2)
		for _, handle := range []string{"s1-1", "s1-2"} {
			_, err := store.GetReferenceToken(context.Background(), handle)
			expectNotFound(t, err)
		}
		for _, handle := range []string{"s2-1", "none"} {
			if _, err := store.GetReferenceToken(context.Background(), handle); err != nil {
				t.Fatalf("token %s outside the session removed: %v", handle, err)
			}
		}
		count, err = store.RemoveReferenceTokensBySession(context.Background(), "session-1")
		expectRemovedCount(t, count, err, 0)
	})
	// The subject of a reference token is its first sub claim, read through
	// Token.GrantSubjectId().
	mustCase(t, "RemoveBySubjectIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectReferenceTokens(t, store)
		count, err := store.RemoveReferenceTokensBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 3)
		expectReferenceTokens(t, store, []string{"s1-a", "s1-a-expired", "s1-b"}, []string{"s2-a", "none-a"})
		count, err = store.RemoveReferenceTokensBySubject(context.Background(), "subject-1")
		expectRemovedCount(t, count, err, 0)
	})
	// A principal with several sub claims yields tokens that carry all of
	// them, and its refresh tokens name the first one. The reference tokens
	// must be found under the same subject: Token.SubjectId() is empty for
	// them, so a store that matches on it keeps them without an error.
	mustCase(t, "RemoveBySubjectUsesFirstSubject", func(t *testing.T) {
		t.Parallel()
		removals := map[string]func(storage.ReferenceTokenStore, string) error{
			"RemoveReferenceTokensBySubject": func(store storage.ReferenceTokenStore, subjectId string) error {
				_, err := store.RemoveReferenceTokensBySubject(context.Background(), subjectId)
				return err
			},
			"RemoveReferenceTokens": func(store storage.ReferenceTokenStore, subjectId string) error {
				return store.RemoveReferenceTokens(context.Background(), subjectId, "client-a")
			},
		}
		for name, remove := range removals {
			store := newStore()
			for handle, subjectIds := range map[string][]string{
				"same-twice": {"subject-1", "subject-1"},
				"two":        {"subject-1", "subject-2"},
			} {
				if err := store.StoreReferenceToken(context.Background(), handle, newSubjectReferenceToken("client-a", subjectIds...)); err != nil {
					t.Fatalf("store %s: %v", handle, err)
				}
			}
			if err := remove(store, "subject-2"); err != nil {
				t.Fatalf("%s(subject-2): %v", name, err)
			}
			expectReferenceTokens(t, store, nil, []string{"same-twice", "two"})
			if err := remove(store, "subject-1"); err != nil {
				t.Fatalf("%s(subject-1): %v", name, err)
			}
			expectReferenceTokens(t, store, []string{"same-twice", "two"}, nil)
		}
	})
	mustCase(t, "RemoveBySubjectAndClientIsolated", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		storeSubjectReferenceTokens(t, store)
		if err := store.RemoveReferenceTokens(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("RemoveReferenceTokens: %v", err)
		}
		expectReferenceTokens(t, store, []string{"s1-a", "s1-a-expired"}, []string{"s1-b", "s2-a", "none-a"})
	})
	mustCase(t, "SubjectMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarSubjects,
			func(store storage.ReferenceTokenStore, handle, subjectId string) error {
				return store.StoreReferenceToken(context.Background(), handle, newSubjectReferenceToken("client-a", subjectId))
			},
			func(store storage.ReferenceTokenStore, handle, _ string) error {
				_, err := store.GetReferenceToken(context.Background(), handle)
				return err
			},
			map[string]func(storage.ReferenceTokenStore, string) error{
				"RemoveReferenceTokensBySubject": func(store storage.ReferenceTokenStore, subjectId string) error {
					_, err := store.RemoveReferenceTokensBySubject(context.Background(), subjectId)
					return err
				},
				"RemoveReferenceTokens": func(store storage.ReferenceTokenStore, subjectId string) error {
					return store.RemoveReferenceTokens(context.Background(), subjectId, "client-a")
				},
			})
	})
	mustCase(t, "ClientMatchIsExact", func(t *testing.T) {
		t.Parallel()
		expectMatchIsExact(t, newStore, similarClients,
			func(store storage.ReferenceTokenStore, handle, clientId string) error {
				return store.StoreReferenceToken(context.Background(), handle, newSubjectReferenceToken(clientId, "subject-1"))
			},
			func(store storage.ReferenceTokenStore, handle, _ string) error {
				_, err := store.GetReferenceToken(context.Background(), handle)
				return err
			},
			map[string]func(storage.ReferenceTokenStore, string) error{
				"RemoveReferenceTokens": func(store storage.ReferenceTokenStore, clientId string) error {
					return store.RemoveReferenceTokens(context.Background(), "subject-1", clientId)
				},
			})
	})
	mustCase(t, "ScopedRemoveEmptyArgumentMatchesNothing", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreReferenceToken(context.Background(), "blank", newReferenceToken("")); err != nil {
			t.Fatalf("store: %v", err)
		}
		count, err := store.RemoveReferenceTokensByClient(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		count, err = store.RemoveReferenceTokensBySession(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		count, err = store.RemoveReferenceTokensBySubject(context.Background(), "")
		expectRemovedCount(t, count, err, 0)
		if _, err := store.GetReferenceToken(context.Background(), "blank"); err != nil {
			t.Fatalf("token with empty fields removed by empty argument: %v", err)
		}
	})
	mustCase(t, "RemoveMissingHandleSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.StoreReferenceToken(context.Background(), "handle-1", newReferenceToken("client-a")); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveReferenceToken(context.Background(), "missing"); err != nil {
			t.Fatalf("Remove(missing) = %v, want nil", err)
		}
		if err := store.RemoveReferenceToken(context.Background(), "handle-1"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if err := store.RemoveReferenceToken(context.Background(), "handle-1"); err != nil {
			t.Fatalf("Remove(already removed) = %v, want nil", err)
		}
	})
	// Refresh-token revocation removes the subject/client pair's reference
	// tokens right after the refresh token; under concurrent revocation the
	// pair may already be gone, and that must not surface as a failure.
	mustCase(t, "RemoveBySubjectAndClientZeroMatchSucceeds", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		if err := store.RemoveReferenceTokens(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("RemoveReferenceTokens on empty store = %v, want nil", err)
		}
		token := newReferenceToken("client-a")
		token.Claims = []*claims.Claim{claims.NewClaim(
			claims.WithClaimType(wicket.JwtClaimTypesSubject),
			claims.WithClaimValue("subject-1"),
		)}
		if err := store.StoreReferenceToken(context.Background(), "h1", token); err != nil {
			t.Fatalf("store: %v", err)
		}
		if err := store.RemoveReferenceTokens(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("RemoveReferenceTokens: %v", err)
		}
		_, err := store.GetReferenceToken(context.Background(), "h1")
		expectNotFound(t, err)
		if err := store.RemoveReferenceTokens(context.Background(), "subject-1", "client-a"); err != nil {
			t.Fatalf("RemoveReferenceTokens after pair already removed = %v, want nil", err)
		}
	})
	mustCase(t, "NoBackgroundGoroutinesScopedRemoval", func(t *testing.T) {
		runNoBackgroundGoroutinesCase(t, newStore, func(store storage.ReferenceTokenStore) {
			_ = store.StoreReferenceToken(context.Background(), "handle-1", newSessionReferenceToken("client-a", "session-1"))
			_, _ = store.RemoveReferenceTokensBySession(context.Background(), "session-1")
			_ = store.StoreReferenceToken(context.Background(), "handle-2", newSessionReferenceToken("client-a", "session-1"))
			_, _ = store.RemoveReferenceTokensByClient(context.Background(), "client-a")
			_ = store.StoreReferenceToken(context.Background(), "handle-3", newSubjectReferenceToken("client-a", "subject-1"))
			_, _ = store.RemoveReferenceTokensBySubject(context.Background(), "subject-1")
			_ = store.StoreReferenceToken(context.Background(), "handle-4", newSubjectReferenceToken("client-a", "subject-1"))
			_ = store.RemoveReferenceTokens(context.Background(), "subject-1", "client-a")
		})
	})
	// Introspection compares the audiences of the record with API resource
	// names, byte for byte, to keep tokens and API resources with
	// RequireResourceGap apart. An adapter that loses them makes every
	// reference token inactive to such a resource, and lets others that share
	// a scope accept the tokens issued to it. Their order has no meaning. The
	// case is MAY-graded because adapters that lose the field have passed the
	// suite so far.
	cfg.mayCase(t, "AudiencesRoundTrip", func(t *testing.T) {
		t.Parallel()
		store := newStore()
		for handle, audiences := range map[string][]string{
			"one":     {"https://api.example/a"},
			"several": {"https://api.example/a", "https://api.example/A", "urn:example:b"},
		} {
			token := newReferenceToken("client-a")
			token.Audiences = slices.Clone(audiences)
			if err := store.StoreReferenceToken(context.Background(), handle, token); err != nil {
				t.Fatalf("store %s: %v", handle, err)
			}
			got, err := store.GetReferenceToken(context.Background(), handle)
			if err != nil {
				t.Fatalf("Get %s: %v", handle, err)
			}
			expectAudiences(t, handle, got.Audiences, audiences)
		}
	})
	cfg.maybeAssertConformsTo(t, "ConformsToCredential", newStore())
}

// expectAudiences compares audiences without regard to their order.
func expectAudiences(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Fatalf("Audiences of %s = %q, want %q in any order", what, got, want)
	}
}

// storeSubjectReferenceTokens stores tokens of subject-1 for two clients, one
// of them expired, a token of subject-2 for the same client, and a token
// issued without a user.
func storeSubjectReferenceTokens(t *testing.T, store storage.ReferenceTokenStore) {
	t.Helper()
	expired := newSubjectReferenceToken("client-a", "subject-1")
	expired.CreationTime = fixedExpired
	expired.Lifetime = 60
	for handle, token := range map[string]*models.Token{
		"s1-a":         newSubjectReferenceToken("client-a", "subject-1"),
		"s1-a-expired": expired,
		"s1-b":         newSubjectReferenceToken("client-b", "subject-1"),
		"s2-a":         newSubjectReferenceToken("client-a", "subject-2"),
		"none-a":       newReferenceToken("client-a"),
	} {
		if err := store.StoreReferenceToken(context.Background(), handle, token); err != nil {
			t.Fatalf("store %s: %v", handle, err)
		}
	}
}

// expectReferenceTokens checks that the removed handles miss and that the
// kept ones are still readable.
func expectReferenceTokens(t *testing.T, store storage.ReferenceTokenStore, removed, kept []string) {
	t.Helper()
	for _, handle := range removed {
		if _, err := store.GetReferenceToken(context.Background(), handle); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("Get(%s) after the removal = %v, want ErrNotFound", handle, err)
		}
	}
	for _, handle := range kept {
		if _, err := store.GetReferenceToken(context.Background(), handle); err != nil {
			t.Fatalf("token %s outside the scope removed: %v", handle, err)
		}
	}
}

// newSubjectReferenceToken builds a reference token with one sub claim per
// subject.
func newSubjectReferenceToken(clientId string, subjectIds ...string) *models.Token {
	token := newReferenceToken(clientId)
	token.Claims = subjectClaims(subjectIds...)
	return token
}

func newReferenceToken(clientId string) *models.Token {
	return &models.Token{
		CreationTime: fixedNow,
		Lifetime:     3600,
		Type:         "reference",
		ClientId:     clientId,
	}
}

// newSessionReferenceToken builds a reference token whose session is carried
// by a sid claim; an empty sessionId yields a token without the claim.
func newSessionReferenceToken(clientId, sessionId string) *models.Token {
	token := newReferenceToken(clientId)
	if sessionId != "" {
		token.Claims = []*claims.Claim{claims.NewClaim(
			claims.WithClaimType(wicket.JwtClaimTypesSessionId),
			claims.WithClaimValue(sessionId),
		)}
	}
	return token
}
