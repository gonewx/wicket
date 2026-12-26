// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/dpop"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	"github.com/gonewx/wicket/storage/models"
)

// steppedTokenStore is the in-memory store with functions a test runs
// around its reads and updates, which it counts. An error of a function is
// answered in place of the call.
type steppedTokenStore struct {
	*storage_impl.RefreshTokenStore
	beforeGet    func(ctx context.Context, key string) error
	afterGet     func(key string)
	beforeUpdate func(ctx context.Context, key string, token *models.RefreshToken) error
	afterUpdate  func(ctx context.Context, key string, err error) error

	reads, updates atomic.Int64
}

func (s *steppedTokenStore) GetRefreshToken(ctx context.Context, key string) (*models.RefreshToken, error) {
	s.reads.Add(1)
	if s.beforeGet != nil {
		if err := s.beforeGet(ctx, key); err != nil {
			return nil, err
		}
	}
	token, err := s.RefreshTokenStore.GetRefreshToken(ctx, key)
	if s.afterGet != nil {
		s.afterGet(key)
	}
	return token, err
}

func (s *steppedTokenStore) UpdateRefreshToken(ctx context.Context, key string, token *models.RefreshToken, expectedVersion int) error {
	s.updates.Add(1)
	if s.beforeUpdate != nil {
		if err := s.beforeUpdate(ctx, key, token); err != nil {
			return err
		}
	}
	err := s.RefreshTokenStore.UpdateRefreshToken(ctx, key, token, expectedVersion)
	if s.afterUpdate != nil {
		return s.afterUpdate(ctx, key, err)
	}
	return err
}

// movableClock is consumptionClock with an offset the test can change.
type movableClock struct{ ahead atomic.Int64 }

func (c *movableClock) Now() time.Time { return consumptionNow.Add(time.Duration(c.ahead.Load())) }

// tokenLog collects log records of concurrent requests.
type tokenLog struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (l *tokenLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buffer.Write(p)
}

func (l *tokenLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buffer.String()
}

// concurrentScene holds one refresh token, stored under "R", that a request
// has validated and is about to update.
type concurrentScene struct {
	store     *steppedTokenStore
	service   *RefreshTokenService
	client    *models.Client
	clock     *movableClock
	logs      *tokenLog
	validated *models.RefreshToken
}

const concurrentHandle = "handle-concurrent-0123456789"

func newConcurrentScene(t *testing.T, usage wicket.TokenUsage, consumption services.RefreshTokenConsumption, prepare func(*models.RefreshToken)) *concurrentScene {
	t.Helper()
	s := &concurrentScene{
		store:  &steppedTokenStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()},
		client: consumptionClient("client-a", usage),
		clock:  &movableClock{},
		logs:   &tokenLog{},
	}
	token := models.NewRefreshToken()
	token.ClientId = s.client.ClientId
	token.SessionId = "session-1"
	token.Subject = subjectNamed("alice")
	token.CreationTime = consumptionNow.Add(-time.Hour)
	token.Lifetime = 86400
	token.AuthorizedScopes = []string{"openid", "api"}
	token.AuthorizedResourceGaps = []string{"https://a.example", "https://b.example"}
	token.DPoPKeyThumbprint = "jkt-1"
	token.SetAccessToken(&models.Token{ClientId: s.client.ClientId, Lifetime: 300}, "")
	if prepare != nil {
		prepare(token)
	}
	require.NoError(t, s.store.StoreRefreshToken(context.Background(), concurrentHandle, token))
	s.service = NewRefreshTokenService(s.store, NewHandleGenerationService())
	s.service.SetConsumption(consumption, s.clock, slog.New(slog.NewJSONHandler(s.logs, nil)))
	result := s.service.ValidateRefreshToken(holderContext, concurrentHandle, s.client)
	require.NoError(t, result.Error)
	s.validated = result.RefreshToken
	return s
}

func subjectNamed(id string) *claims.ClaimsPrincipal {
	subject := claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(id))
	return &claims.ClaimsPrincipal{Identities: []*claims.ClaimsIdentity{
		claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims([]*claims.Claim{subject})),
	}}
}

// update runs the update of the request that validated the token.
func (s *concurrentScene) update(ctx context.Context) (string, error) {
	return s.service.UpdateRefreshToken(ctx, &responses_models.RefreshTokenUpdateRequest{
		Handle:       concurrentHandle,
		Client:       s.client,
		RefreshToken: s.validated,
		AccessToken:  &models.Token{ClientId: s.client.ClientId, Lifetime: 600},
	})
}

// change rewrites the stored record as another writer does.
func (s *concurrentScene) change(t *testing.T, change func(*models.RefreshToken)) {
	t.Helper()
	token, err := s.store.RefreshTokenStore.GetRefreshToken(context.Background(), concurrentHandle)
	require.NoError(t, err)
	change(token)
	require.NoError(t, s.store.RefreshTokenStore.UpdateRefreshToken(context.Background(), concurrentHandle, token, token.Version))
}

// stored returns the record, or nil once it is removed.
func (s *concurrentScene) stored(t *testing.T) *models.RefreshToken {
	t.Helper()
	token, err := s.store.RefreshTokenStore.GetRefreshToken(context.Background(), concurrentHandle)
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	require.NoError(t, err)
	return token
}

// keptUsages are the redemptions that keep the handle.
var keptUsages = map[string]struct {
	usage       wicket.TokenUsage
	consumption services.RefreshTokenConsumption
}{
	"one-time, kept": {wicket.TokenUsageOneTimeOnly, services.RefreshTokenKeptOnRedemption},
	"reuse":          {wicket.TokenUsageReUse, services.RefreshTokenMarkedOnRedemption},
}

// Another write lands between the validation and the update of a request
// that keeps the handle. While the token still authorizes what the request was
// validated for, the request succeeds with the same handle; otherwise it is
// refused. Either way it leaves the record as the other writer left it.
func TestRefreshTokenUpdatedConcurrently(t *testing.T) {
	t.Parallel()
	redeemOnce := func(t *testing.T, s *concurrentScene) { requireIssued(t, s.service, concurrentHandle, s.client) }
	changed := func(change func(*models.RefreshToken)) func(*testing.T, *concurrentScene) {
		return func(t *testing.T, s *concurrentScene) { s.change(t, change) }
	}
	consume := changed(func(token *models.RefreshToken) {
		now := consumptionNow
		token.ConsumedTime = &now
	})
	cases := map[string]struct {
		prepare func(*models.RefreshToken)
		between func(*testing.T, *concurrentScene)
		// ctx is the context of the update, holderContext when nil.
		ctx  context.Context
		want string
	}{
		"redeemed": {between: redeemOnce, want: outcomeIssued},
		"redeemed 20 times": {between: func(t *testing.T, s *concurrentScene) {
			for range 20 {
				redeemOnce(t, s)
			}
		}, want: outcomeIssued},
		"lists in another order": {between: changed(func(token *models.RefreshToken) {
			token.AuthorizedScopes = []string{"api", "openid"}
			token.AuthorizedResourceGaps = []string{"https://b.example", "https://a.example"}
		}), want: outcomeIssued},
		"written without a creation time": {
			prepare: func(token *models.RefreshToken) { token.CreationTime, token.Lifetime = time.Time{}, 0 },
			between: changed(func(*models.RefreshToken) {}), want: outcomeIssued,
		},
		"consumed": {between: consume, want: outcomeInvalidGrant},
		"redeemed, then consumed": {between: func(t *testing.T, s *concurrentScene) {
			redeemOnce(t, s)
			consume(t, s)
		}, want: outcomeInvalidGrant},
		"redeemed, then removed": {between: func(t *testing.T, s *concurrentScene) {
			redeemOnce(t, s)
			require.NoError(t, s.store.RemoveRefreshToken(context.Background(), concurrentHandle))
		}, want: outcomeInvalidGrant},
		"redeemed, then expired": {between: func(t *testing.T, s *concurrentScene) {
			redeemOnce(t, s)
			s.clock.ahead.Store(int64(24 * time.Hour))
		}, want: outcomeInvalidGrant},
		"redeemed, then its session revoked": {between: func(t *testing.T, s *concurrentScene) {
			redeemOnce(t, s)
			removed, err := s.store.RemoveRefreshTokensBySession(context.Background(), "session-1")
			require.NoError(t, err)
			require.Equal(t, 1, removed)
		}, want: outcomeInvalidGrant},
		"redeemed, then its client revoked": {between: func(t *testing.T, s *concurrentScene) {
			redeemOnce(t, s)
			removed, err := s.store.RemoveRefreshTokensByClient(context.Background(), s.client.ClientId)
			require.NoError(t, err)
			require.Equal(t, 1, removed)
		}, want: outcomeInvalidGrant},
		"client changed":           {between: changed(func(token *models.RefreshToken) { token.ClientId = "client-b" }), want: outcomeInvalidGrant},
		"subject changed":          {between: changed(func(token *models.RefreshToken) { token.Subject = subjectNamed("bob") }), want: outcomeInvalidGrant},
		"session changed":          {between: changed(func(token *models.RefreshToken) { token.SessionId = "session-2" }), want: outcomeInvalidGrant},
		"bound to another key":     {between: changed(func(token *models.RefreshToken) { token.DPoPKeyThumbprint = "jkt-2" }), want: outcomeInvalidGrant},
		"no longer bound to a key": {between: changed(func(token *models.RefreshToken) { token.DPoPKeyThumbprint = "" }), want: outcomeInvalidGrant},
		"updated without its key": {
			between: redeemOnce, ctx: dpop.WithProof(context.Background(), "jkt-2"), want: outcomeInvalidGrant,
		},
		"scope reduced":     {between: changed(func(token *models.RefreshToken) { token.AuthorizedScopes = []string{"openid"} }), want: outcomeInvalidGrant},
		"resources reduced": {between: changed(func(token *models.RefreshToken) { token.AuthorizedResourceGaps = []string{"https://a.example"} }), want: outcomeInvalidGrant},
		"no resource left, where none was named": {
			prepare: func(token *models.RefreshToken) { token.AuthorizedResourceGaps = nil },
			between: changed(func(token *models.RefreshToken) { token.AuthorizedResourceGaps = []string{} }), want: outcomeInvalidGrant,
		},
	}
	for name, tc := range cases {
		for usageName, usage := range keptUsages {
			t.Run(name+", "+usageName, func(t *testing.T) {
				t.Parallel()
				s := newConcurrentScene(t, usage.usage, usage.consumption, tc.prepare)
				tc.between(t, s)
				before := s.stored(t)
				s.store.reads.Store(0)
				s.store.updates.Store(0)
				ctx := tc.ctx
				if ctx == nil {
					ctx = holderContext
				}

				handle, err := s.update(ctx)

				if tc.want == outcomeIssued {
					require.NoError(t, err)
					require.Equal(t, concurrentHandle, handle)
				} else {
					require.ErrorIs(t, err, storage.ErrVersionConflict)
					require.Empty(t, handle)
				}
				require.Equal(t, before, s.stored(t), "the request changed or recreated the record")
				require.EqualValues(t, 1, s.store.updates.Load(), "updates")
				require.LessOrEqual(t, s.store.reads.Load(), int64(1), "reads after the conflict")
				require.Empty(t, s.logs.String())
			})
		}
	}
}

// The lifetime the first writer stored under sliding expiration stands.
func TestRefreshTokenUpdatedConcurrentlyKeepsTheSlidingLifetime(t *testing.T) {
	t.Parallel()
	s := newConcurrentScene(t, wicket.TokenUsageReUse, services.RefreshTokenKeptOnRedemption, nil)
	s.client.RefreshTokenExpiration = wicket.TokenExpirationSliding
	s.client.SlidingRefreshTokenLifetime = 600
	s.client.AbsoluteRefreshTokenLifetime = 86400
	requireIssued(t, s.service, concurrentHandle, s.client)
	written := s.stored(t).Lifetime
	require.Equal(t, 4200, written)

	s.clock.ahead.Store(int64(5 * time.Second))
	handle, err := s.update(holderContext)
	require.NoError(t, err)
	require.Equal(t, concurrentHandle, handle)
	require.Equal(t, written, s.stored(t).Lifetime)
}

// A store that fails when the record is read again is at fault, not the token.
func TestRefreshTokenUpdatedConcurrentlyReadFails(t *testing.T) {
	t.Parallel()
	for name, usage := range keptUsages {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newConcurrentScene(t, usage.usage, usage.consumption, nil)
			requireIssued(t, s.service, concurrentHandle, s.client)
			before := s.stored(t)
			cause := &echoingStoreError{handle: concurrentHandle}
			s.store.beforeGet = func(context.Context, string) error { return cause }

			handle, err := s.update(holderContext)

			require.Empty(t, handle)
			requireRedacted(t, err, cause, refreshTokenUpdateFailureMessage, s.logs.String(), "update", "client-a")
			require.Equal(t, before, s.stored(t))
		})
	}
}

// A conflict on a record that has not moved on is not a concurrent update:
// the store does not keep versions, or reads from a stale copy.
func TestRefreshTokenUnmovedConflict(t *testing.T) {
	t.Parallel()
	for name, usage := range keptUsages {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newConcurrentScene(t, usage.usage, usage.consumption, nil)
			before := s.stored(t)
			s.store.beforeUpdate = func(context.Context, string, *models.RefreshToken) error {
				return fmt.Errorf("%s: key=%s: %w", storeSecret, concurrentHandle, storage.ErrVersionConflict)
			}

			handle, err := s.update(holderContext)

			require.Empty(t, handle)
			require.ErrorIs(t, err, storage.ErrVersionConflict)
			require.Equal(t, refreshTokenUpdateFailureMessage, err.Error())
			require.EqualValues(t, 1, s.store.updates.Load())
			require.Equal(t, before, s.stored(t))
			logs := s.logs.String()
			require.Equal(t, 1, strings.Count(logs, "\n"), logs)
			require.Contains(t, logs, `"level":"ERROR","msg":"Refresh token store failed"`)
			require.Contains(t, logs, `"category":"update"`)
			require.NotContains(t, logs, concurrentHandle)
			require.NotContains(t, logs, storeSecret)
		})
	}
}

// Requests that validated the same version together: all of them succeed while
// the handle is kept, exactly one under rotation.
func TestRefreshTokenParallelRedemptions(t *testing.T) {
	t.Parallel()
	const requests = 100
	for name, consumption := range map[string]services.RefreshTokenConsumption{
		"kept":    services.RefreshTokenKeptOnRedemption,
		"removed": services.RefreshTokenRemovedOnRedemption,
		"marked":  services.RefreshTokenMarkedOnRedemption,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := newRotationStore()
			client := consumptionClient("client-a", wicket.TokenUsageOneTimeOnly)
			issueRefreshToken(t, store, "R", client)
			service := consumptionService(store, consumption)
			validated := make([]*models.RefreshToken, requests)
			for i := range validated {
				result := service.ValidateRefreshToken(holderContext, "R", client)
				require.NoError(t, result.Error)
				validated[i] = result.RefreshToken
			}

			handles, errs := make([]string, requests), make([]error, requests)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range requests {
				wg.Go(func() {
					<-start
					handles[i], errs[i] = service.UpdateRefreshToken(holderContext, &responses_models.RefreshTokenUpdateRequest{
						Handle: "R", Client: client, RefreshToken: validated[i],
						AccessToken: &models.Token{ClientId: client.ClientId},
					})
				})
			}
			close(start)
			wg.Wait()

			succeeded := 0
			for i, err := range errs {
				if err != nil {
					require.ErrorIs(t, err, storage.ErrVersionConflict)
					continue
				}
				succeeded++
				require.Equal(t, consumption.Rotates(), handles[i] != "R", "handle %q", handles[i])
			}
			if consumption.Rotates() {
				require.Equal(t, 1, succeeded)
				return
			}
			require.Equal(t, requests, succeeded)
			require.Equal(t, 2, getRefreshToken(t, store, "R").Version, "only the first request writes")
		})
	}
}

// The token is revoked after the update has met the conflict and before the
// record is read again.
func TestRefreshTokenRevokedAfterTheConflict(t *testing.T) {
	t.Parallel()
	for name, revoke := range map[string]func(storage.RefreshTokenStore) (int, error){
		"by session": func(store storage.RefreshTokenStore) (int, error) {
			return store.RemoveRefreshTokensBySession(context.Background(), "session-1")
		},
		"by client": func(store storage.RefreshTokenStore) (int, error) {
			return store.RemoveRefreshTokensByClient(context.Background(), "client-a")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newConcurrentScene(t, wicket.TokenUsageOneTimeOnly, services.RefreshTokenKeptOnRedemption, nil)
			requireIssued(t, s.service, concurrentHandle, s.client)
			conflicts := 0
			s.store.afterUpdate = func(_ context.Context, _ string, err error) error {
				if errors.Is(err, storage.ErrVersionConflict) {
					conflicts++
					removed, revokeErr := revoke(s.store)
					require.NoError(t, revokeErr)
					require.Equal(t, 1, removed)
				}
				return err
			}

			handle, err := s.update(holderContext)

			require.Equal(t, 1, conflicts)
			require.ErrorIs(t, err, storage.ErrVersionConflict)
			require.Empty(t, handle)
			require.Nil(t, s.stored(t))
			requireRefused(t, s.service, concurrentHandle, s.client)
		})
	}
}

// Two instances of different consumptions redeem the same handle at once, as
// while a new setting is being rolled out: at most one redemption rotates, and
// after it the old handle is refused by both.
func TestRefreshTokenMixedConsumption(t *testing.T) {
	t.Parallel()
	const rounds, callers = 200, 4
	client := consumptionClient("client-a", wicket.TokenUsageOneTimeOnly)
	for round := range rounds {
		store := newRotationStore()
		issueRefreshToken(t, store, "R", client)
		kept := consumptionService(store, services.RefreshTokenKeptOnRedemption)
		marked := consumptionService(store, services.RefreshTokenMarkedOnRedemption)
		var rotated atomic.Int64
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 2 * callers {
			service := kept
			if i%2 == 1 {
				service = marked
			}
			wg.Go(func() {
				<-start
				next, outcome, err := redeem(t, service, "R", client)
				switch {
				case outcome == outcomeServerError:
					t.Errorf("round %d: %v", round, err)
				case outcome == outcomeIssued && next != "R":
					rotated.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()

		require.LessOrEqual(t, rotated.Load(), int64(1), "round %d", round)
		if rotated.Load() == 1 {
			requireRefused(t, kept, "R", client)
			requireRefused(t, marked, "R", client)
			require.NotNil(t, getRefreshToken(t, store, "R").ConsumedTime)
		} else {
			requireIssued(t, kept, "R", client)
		}
	}
}
