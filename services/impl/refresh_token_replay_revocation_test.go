// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/internal/handlekey"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	"github.com/gonewx/wicket/storage/models"
)

const (
	replayRevokedMessage  = "Consumed refresh token presented again by its client; the refresh tokens issued after it are revoked"
	replayProgressMessage = "Progress of an incomplete refresh token revocation could not be stored"
)

// tokenChain is a grant redeemed many times under the marking consumption: every
// record but the newest is consumed and links to the next one.
type tokenChain struct {
	store *steppedTokenStore
	// hashed tells which records are stored under the hash of their handle.
	hashed  func(i int) bool
	records int
	client  *models.Client
	logs    *tokenLog
}

func chainHandle(i int) string { return fmt.Sprintf("handle-chain-%04d", i) }

// key is the key record i is stored under, and the link of the one before.
func (c *tokenChain) key(i int) string {
	if c.hashed(i) {
		return storage.HandleKey(storage.HandleKindRefreshToken, chainHandle(i))
	}
	return chainHandle(i)
}

// chainForms are the forms the keys and links of a chain of n records can have:
// a change of the handle storage half way leaves both.
func chainForms(n int) map[string]func(int) bool {
	return map[string]func(int) bool{
		"handles":              func(int) bool { return false },
		"hashes":               func(int) bool { return true },
		"handles, then hashes": func(i int) bool { return i >= n/2 },
		"hashes, then handles": func(i int) bool { return i < n/2 },
	}
}

func newTokenChain(t *testing.T, records int, hashed func(int) bool) *tokenChain {
	t.Helper()
	c := &tokenChain{
		store:   &steppedTokenStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()},
		hashed:  hashed,
		records: records,
		client:  consumptionClient("client-a", wicket.TokenUsageOneTimeOnly),
		logs:    &tokenLog{},
	}
	for i := range records {
		token := models.NewRefreshToken()
		token.ClientId = c.client.ClientId
		token.CreationTime = consumptionNow.Add(-time.Hour)
		token.Lifetime = 86400
		token.DPoPKeyThumbprint = "jkt-1"
		if i < records-1 {
			consumed := consumptionNow
			token.ConsumedTime = &consumed
			token.RotatedTo = c.key(i + 1)
		}
		require.NoError(t, c.store.StoreRefreshToken(context.Background(), c.key(i), token))
	}
	return c
}

// service returns a service that stores handles as mode says, over the
// stores of the chain.
func (c *tokenChain) service(mode storage.HandleStorage, consumption services.RefreshTokenConsumption) *RefreshTokenService {
	store := handlekey.NewRefreshTokenStore(c.store, handlekey.Keys{Storage: func() storage.HandleStorage { return mode }})
	service := NewRefreshTokenService(store, NewHandleGenerationService())
	service.SetConsumption(consumption, consumptionClock{}, slog.New(slog.NewTextHandler(c.logs, nil)))
	return service
}

func (c *tokenChain) marking() *RefreshTokenService {
	return c.service(storage.HandleStorageHashed, services.RefreshTokenMarkedOnRedemption)
}

// replay presents the oldest token again and classifies the answer.
func (c *tokenChain) replay(t *testing.T, ctx context.Context, service *RefreshTokenService) (string, error) {
	t.Helper()
	_, outcome, err := redeemIn(t, ctx, service, chainHandle(0), c.client)
	return outcome, err
}

// record reads record i under either key.
func (c *tokenChain) record(t *testing.T, i int) *models.RefreshToken {
	t.Helper()
	token, err := c.store.RefreshTokenStore.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, chainHandle(i)))
	if errors.Is(err, storage.ErrNotFound) {
		token, err = c.store.RefreshTokenStore.GetRefreshToken(context.Background(), chainHandle(i))
	}
	require.NoError(t, err)
	return token
}

func (c *tokenChain) newestRevoked(t *testing.T) bool {
	t.Helper()
	return c.record(t, c.records-1).ConsumedTime != nil
}

// requireNoKeyLogged checks that the log names no handle and no key, and
// nothing a store put in its error.
func (c *tokenChain) requireNoKeyLogged(t *testing.T) {
	t.Helper()
	logs := c.logs.String()
	for _, secret := range []string{"handle-chain-", storage.HandleKeyPrefix, storeSecret} {
		require.NotContains(t, logs, secret)
	}
}

// readsTake makes every read take d; heeding tells whether the store gives up
// once the context is done.
func (c *tokenChain) readsTake(d time.Duration, heeding bool) {
	c.store.beforeGet = func(ctx context.Context, _ string) error {
		if !heeding {
			time.Sleep(d)
			return nil
		}
		select {
		case <-time.After(d):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// The revocation a replay sets off completes although the request ends long
// before it.
func TestReplayRevocationOutlivesTheRequest(t *testing.T) {
	t.Parallel()
	const records = 300
	for ending, begin := range map[string]func(context.Context) (context.Context, context.CancelFunc){
		"past its deadline": func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 100*time.Millisecond)
		},
		"cancelled": func(ctx context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(ctx)
			time.AfterFunc(100*time.Millisecond, cancel)
			return ctx, cancel
		},
	} {
		for form, hashed := range chainForms(records) {
			t.Run(ending+", "+form, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					c := newTokenChain(t, records, hashed)
					c.readsTake(10*time.Millisecond, true)
					c.store.beforeUpdate = func(ctx context.Context, _ string, _ *models.RefreshToken) error { return ctx.Err() }
					ctx, cancel := begin(holderContext)
					defer cancel()

					outcome, err := c.replay(t, ctx, c.marking())

					require.Error(t, ctx.Err(), "the request has not ended")
					require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
					require.True(t, c.newestRevoked(t))
					require.Empty(t, c.record(t, 0).RotatedTo, "the replayed token still links to the chain")
					logs := c.logs.String()
					require.Equal(t, 1, strings.Count(logs, "\n"), logs)
					require.Contains(t, logs, "level=WARN")
					require.Contains(t, logs, replayRevokedMessage)
					c.requireNoKeyLogged(t)
				})
			})
		}
	}
}

// A chain too long for one walk is revoked in several: every presentation
// ends in time and the next one goes on where it stopped.
func TestReplayRevocationContinuesAfterItsLimit(t *testing.T) {
	t.Parallel()
	const records, read = 300, 100 * time.Millisecond
	for name, heeding := range map[string]bool{"store heeds the context": true, "store ignores the context": false} {
		for form, hashed := range chainForms(records) {
			t.Run(name+", "+form, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					c := newTokenChain(t, records, hashed)
					c.readsTake(read, heeding)
					service := c.marking()

					unfinished := 0
					for {
						link := c.record(t, 0).RotatedTo
						started := time.Now()
						outcome, err := c.replay(t, holderContext, service)
						// The replayed record itself takes up to three reads.
						require.LessOrEqual(t, time.Since(started), replayRevocationTimeout+replayRecordTimeout+3*read)
						if outcome == outcomeInvalidGrant {
							break
						}
						require.Equal(t, outcomeServerError, outcome, "%v", err)
						require.ErrorIs(t, err, context.DeadlineExceeded)
						require.False(t, c.newestRevoked(t))
						require.NotEqual(t, link, c.record(t, 0).RotatedTo, "no progress")
						unfinished++
						require.Less(t, unfinished, 10, "the revocation does not complete")
					}

					require.NotZero(t, unfinished, "one walk was enough")
					require.True(t, c.newestRevoked(t))
					logs := c.logs.String()
					require.Equal(t, unfinished, strings.Count(logs, "category=revoke errorType=context.deadlineExceededError"), logs)
					require.Equal(t, 1, strings.Count(logs, replayRevokedMessage), logs)
					require.Equal(t, unfinished+1, strings.Count(logs, "\n"), logs)
					c.requireNoKeyLogged(t)
				})
			})
		}
	}
}

// A store failure half way loses nothing of the walk, even when the request
// ends with it.
func TestReplayRevocationKeepsProgressOnStoreFailure(t *testing.T) {
	t.Parallel()
	const records, failing = 100, 60
	for form, hashed := range chainForms(records) {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			c := newTokenChain(t, records, hashed)
			service := c.marking()
			ctx, cancel := context.WithCancel(holderContext)
			defer cancel()
			cause := &echoingStoreError{handle: chainHandle(failing)}
			c.store.beforeGet = func(_ context.Context, key string) error {
				if key != c.key(failing) {
					return nil
				}
				cancel()
				return cause
			}
			c.store.beforeUpdate = func(ctx context.Context, _ string, _ *models.RefreshToken) error { return ctx.Err() }

			outcome, err := c.replay(t, ctx, service)

			require.Equal(t, outcomeServerError, outcome)
			require.ErrorIs(t, err, cause)
			require.Equal(t, refreshTokenRevokeFailureMessage, err.Error())
			replayed := c.record(t, 0)
			require.Equal(t, c.key(failing), replayed.RotatedTo)
			require.NotNil(t, replayed.ConsumedTime)
			require.False(t, c.newestRevoked(t))

			var read []string
			c.store.beforeGet = func(_ context.Context, key string) error {
				read = append(read, key)
				return nil
			}
			outcome, err = c.replay(t, holderContext, service)
			require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
			require.True(t, c.newestRevoked(t))
			for i := 1; i < failing; i++ {
				require.NotContains(t, read, c.key(i), "record %d was read again", i)
			}
			require.Contains(t, read, c.key(failing))
			logs := c.logs.String()
			require.Equal(t, 1, strings.Count(logs, "level=ERROR"), logs)
			require.Equal(t, 1, strings.Count(logs, "level=WARN"), logs)
			c.requireNoKeyLogged(t)
		})
	}
}

// The revocation runs apart from the request, so a store that stops it has
// failed, also when the caller has left and the store calls it a cancellation.
func TestReplayRevocationFailureIsAnErrorAfterTheCallerLeft(t *testing.T) {
	t.Parallel()
	const records = 5
	for form, hashed := range chainForms(records) {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			c := newTokenChain(t, records, hashed)
			ctx, cancel := context.WithCancel(holderContext)
			defer cancel()
			c.store.beforeGet = func(_ context.Context, key string) error {
				if key != c.key(3) {
					return nil
				}
				cancel()
				return context.Canceled
			}

			outcome, err := c.replay(t, ctx, c.marking())

			require.Equal(t, outcomeServerError, outcome)
			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, 1, strings.Count(c.logs.String(), "level=ERROR msg=\"Refresh token store failed\""), c.logs.String())
		})
	}
}

// Replays of one token at once end with the newest token revoked, whichever of
// them gets there first.
func TestParallelReplays(t *testing.T) {
	t.Parallel()
	const rounds, replays, records = 30, 8, 20
	for range rounds {
		c := newTokenChain(t, records, chainForms(records)["handles, then hashes"])
		service := c.marking()
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range replays {
			wg.Go(func() {
				<-start
				if outcome, err := c.replay(t, holderContext, service); outcome != outcomeInvalidGrant {
					t.Errorf("replay: %s (%v)", outcome, err)
				}
			})
		}
		close(start)
		wg.Wait()
		require.True(t, c.newestRevoked(t))
		require.Equal(t, 1, strings.Count(c.logs.String(), replayRevokedMessage))
	}
}

// The newest token is redeemed between the read and the write of the walk: the
// redemption stands, and the token it issued is revoked.
func TestReplayRevocationOvertakenByARedemption(t *testing.T) {
	t.Parallel()
	const records = 3
	for form, hashed := range chainForms(records) {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			c := newTokenChain(t, records, hashed)
			service := c.marking()
			successor := ""
			c.store.afterGet = func(key string) {
				if key == c.key(records-1) {
					c.store.afterGet = nil
					successor = requireIssued(t, service, chainHandle(records-1), c.client)
				}
			}

			outcome, err := c.replay(t, holderContext, service)

			require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
			require.NotEmpty(t, successor)
			require.Equal(t, storage.HandleKey(storage.HandleKindRefreshToken, successor), c.record(t, records-1).RotatedTo, "the redemption was overwritten")
			requireRefused(t, service, successor, c.client)
		})
	}
}

// A walk that fails after another replay has completed does not link the
// replayed token to the chain again.
func TestReplayRevocationProgressBehindAnotherReplay(t *testing.T) {
	t.Parallel()
	const records = 6
	c := newTokenChain(t, records, chainForms(records)["hashes"])
	service := c.marking()
	c.store.beforeGet = func(_ context.Context, key string) error {
		if key != c.key(3) {
			return nil
		}
		c.store.beforeGet = nil
		outcome, err := c.replay(t, holderContext, service)
		require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
		return &echoingStoreError{handle: key}
	}

	outcome, err := c.replay(t, holderContext, service)

	require.Equal(t, outcomeServerError, outcome, "%v", err)
	require.True(t, c.newestRevoked(t))
	require.Empty(t, c.record(t, 0).RotatedTo)
	require.NotContains(t, c.logs.String(), replayProgressMessage, "losing to another replay is not a failure")
}

// A store that hangs on the write to the replayed record holds the request up
// for a limited time only.
func TestReplayRevocationLimitsTheWriteToTheReplayedRecord(t *testing.T) {
	t.Parallel()
	const records = 6
	for name, failing := range map[string]bool{"after a revocation": false, "after a failure": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newTokenChain(t, records, chainForms(records)["hashes"])
				c.store.beforeGet = func(_ context.Context, key string) error {
					if failing && key == c.key(3) {
						return &echoingStoreError{handle: key}
					}
					return nil
				}
				c.store.beforeUpdate = func(ctx context.Context, key string, _ *models.RefreshToken) error {
					if key != c.key(0) {
						return nil
					}
					<-ctx.Done()
					return ctx.Err()
				}
				started := time.Now()
				outcome, err := c.replay(t, holderContext, c.marking())
				require.Equal(t, replayRecordTimeout, time.Since(started))
				want := outcomeInvalidGrant
				if failing {
					want = outcomeServerError
				}
				require.Equal(t, want, outcome, "%v", err)
				require.Equal(t, !failing, c.newestRevoked(t))
				require.Equal(t, 1, strings.Count(c.logs.String(), "errorType=context.deadlineExceededError"), c.logs.String())
			})
		})
	}
}

// Whoever presents a bound token without its key, or as another client,
// revokes nothing and moves no link; the key of a request that has ended
// still counts.
func TestReplayRevocationNeedsTheProofOfTheRequest(t *testing.T) {
	t.Parallel()
	const records = 5
	ended := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return ctx
	}
	for name, tc := range map[string]struct {
		ctx      context.Context
		clientId string
		revokes  bool
	}{
		"no proof":                      {ctx: context.Background(), clientId: "client-a"},
		"another key":                   {ctx: dpop.WithProof(context.Background(), "jkt-2"), clientId: "client-a"},
		"another client":                {ctx: holderContext, clientId: "client-b"},
		"another key, request ended":    {ctx: ended(dpop.WithProof(context.Background(), "jkt-2")), clientId: "client-a"},
		"the key, request ended":        {ctx: ended(holderContext), clientId: "client-a", revokes: true},
		"the key, request still active": {ctx: holderContext, clientId: "client-a", revokes: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newTokenChain(t, records, chainForms(records)["hashes"])
			c.client = consumptionClient(tc.clientId, wicket.TokenUsageOneTimeOnly)
			before := c.record(t, 0)
			c.store.beforeGet = func(ctx context.Context, key string) error {
				if key == c.key(0) {
					return nil // the read before the token is known to be replayed
				}
				return ctx.Err()
			}
			c.store.beforeUpdate = func(ctx context.Context, _ string, _ *models.RefreshToken) error { return ctx.Err() }

			outcome, err := c.replay(t, tc.ctx, c.marking())

			require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
			require.Equal(t, tc.revokes, c.newestRevoked(t))
			if !tc.revokes {
				require.Equal(t, before, c.record(t, 0))
				require.Empty(t, c.logs.String())
			}
		})
	}
}

// Neither the revocation nor the progress can be written: the link stays, and
// the next presentation walks the whole chain.
func TestReplayRevocationWhoseProgressIsNotStored(t *testing.T) {
	t.Parallel()
	const records = 10
	for form, hashed := range chainForms(records) {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			c := newTokenChain(t, records, hashed)
			service := c.marking()
			before := c.record(t, 0)
			c.store.beforeUpdate = func(_ context.Context, key string, _ *models.RefreshToken) error {
				return &echoingStoreError{handle: key}
			}

			outcome, err := c.replay(t, holderContext, service)

			require.Equal(t, outcomeServerError, outcome)
			require.Equal(t, refreshTokenRevokeFailureMessage, err.Error())
			require.Equal(t, before, c.record(t, 0))
			require.False(t, c.newestRevoked(t))
			logs := c.logs.String()
			require.Equal(t, 2, strings.Count(logs, "\n"), logs)
			require.Contains(t, logs, "level=WARN msg=\""+replayProgressMessage+"\" errorType=*impl.echoingStoreError")
			require.Contains(t, logs, "level=ERROR")

			c.store.beforeUpdate = nil
			outcome, err = c.replay(t, holderContext, service)
			require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
			require.True(t, c.newestRevoked(t))
			c.requireNoKeyLogged(t)
		})
	}
}

// A store that applies the revocation and reports a failure: the next
// presentation finds no valid token, and does not say that none was revoked.
func TestReplayRevocationAppliedDespiteAnError(t *testing.T) {
	t.Parallel()
	const records = 4
	c := newTokenChain(t, records, chainForms(records)["hashes"])
	service := c.marking()
	c.store.afterUpdate = func(_ context.Context, key string, err error) error {
		if key == c.key(records-1) {
			return &echoingStoreError{handle: key}
		}
		return err
	}

	outcome, err := c.replay(t, holderContext, service)
	require.Equal(t, outcomeServerError, outcome, "%v", err)
	require.True(t, c.newestRevoked(t))

	outcome, err = c.replay(t, holderContext, service)
	require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
	logs := c.logs.String()
	require.Contains(t, logs, "its links lead to no valid refresh token\"")
	require.NotContains(t, logs, "none was revoked")
	c.requireNoKeyLogged(t)
}

// The newest token was revoked although the store reported a failure, and its
// record has been removed since: the warning speaks of this attempt only.
func TestReplayRevocationAppliedDespiteAnErrorThenRemoved(t *testing.T) {
	t.Parallel()
	const records = 4
	c := newTokenChain(t, records, chainForms(records)["hashes"])
	service := c.marking()
	c.store.afterUpdate = func(_ context.Context, key string, err error) error {
		if key == c.key(records-1) {
			return &echoingStoreError{handle: key}
		}
		return err
	}
	outcome, err := c.replay(t, holderContext, service)
	require.Equal(t, outcomeServerError, outcome, "%v", err)
	require.True(t, c.newestRevoked(t))
	require.NoError(t, c.store.RemoveRefreshToken(context.Background(), c.key(records-1)))

	outcome, err = c.replay(t, holderContext, service)

	require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
	logs := c.logs.String()
	require.Contains(t, logs, "issued after it was not found, so this attempt revoked none")
	require.NotContains(t, logs, "none was revoked")
	c.requireNoKeyLogged(t)
}

// The replayed record is removed before its link is written: it stays
// removed, and neither the answer nor the log changes.
func TestReplayRevocationOfARecordRemovedMeanwhile(t *testing.T) {
	t.Parallel()
	const records = 6
	for name, failing := range map[string]bool{"after a revocation": false, "after a failure": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newTokenChain(t, records, chainForms(records)["hashes"])
			cause := &echoingStoreError{handle: chainHandle(3)}
			c.store.beforeGet = func(_ context.Context, key string) error {
				if failing && key == c.key(3) {
					return cause
				}
				return nil
			}
			removed := false
			c.store.beforeUpdate = func(ctx context.Context, key string, _ *models.RefreshToken) error {
				if key != c.key(0) {
					return nil
				}
				removed = true
				return c.store.RefreshTokenStore.RemoveRefreshToken(ctx, key)
			}

			outcome, err := c.replay(t, holderContext, c.marking())

			want := outcomeInvalidGrant
			if failing {
				want = outcomeServerError
				require.ErrorIs(t, err, cause)
			}
			require.Equal(t, want, outcome, "%v", err)
			require.True(t, removed, "the link was not written")
			_, err = c.store.RefreshTokenStore.GetRefreshToken(context.Background(), c.key(0))
			require.ErrorIs(t, err, storage.ErrNotFound, "the removed record was written back")
			require.Equal(t, !failing, c.newestRevoked(t))
			logs := c.logs.String()
			require.Equal(t, 1, strings.Count(logs, "\n"), logs)
		})
	}
}

// Against a store without any latency the walk pauses before it tries a record
// again, and the pause ends with the time of the walk.
func TestReplayRevocationPausesBetweenConflicts(t *testing.T) {
	t.Parallel()
	const records = 2
	synctest.Test(t, func(t *testing.T) {
		c := newTokenChain(t, records, chainForms(records)["hashes"])
		// No more attempts than pauses of the shortest length allow.
		most := int(replayRevocationTimeout / time.Millisecond)
		attempts := 0
		c.store.beforeUpdate = func(ctx context.Context, key string, _ *models.RefreshToken) error {
			if key != c.key(records-1) {
				return nil
			}
			attempts++
			if attempts > most {
				return &echoingStoreError{handle: key}
			}
			newest := c.record(t, records-1)
			return c.store.RefreshTokenStore.UpdateRefreshToken(ctx, key, newest, newest.Version)
		}
		started := time.Now()

		outcome, err := c.replay(t, holderContext, c.marking())

		require.LessOrEqual(t, attempts, most, "the walk does not pause")
		require.GreaterOrEqual(t, attempts, most/5, "the walk pauses too long")
		require.Equal(t, outcomeServerError, outcome)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, replayRevocationTimeout, time.Since(started))
	})
}

// migrate moves every record of the chain to its hashed key, then rewrites
// the links, as the upgrade to hashed keys describes. The versions stay.
func (c *tokenChain) migrate(t *testing.T) {
	t.Helper()
	ctx, store := context.Background(), c.store.RefreshTokenStore
	move := func(i int, key string, link string) {
		token := c.record(t, i)
		version := token.Version
		if link != "" && token.RotatedTo != "" {
			token.RotatedTo = link
		}
		require.NoError(t, store.RemoveRefreshToken(ctx, chainHandle(i)))
		require.NoError(t, store.RemoveRefreshToken(ctx, key))
		require.NoError(t, store.StoreRefreshToken(ctx, key, token))
		for token.Version < version {
			require.NoError(t, store.UpdateRefreshToken(ctx, key, token, token.Version))
		}
	}
	for i := range c.records {
		move(i, storage.HandleKey(storage.HandleKindRefreshToken, chainHandle(i)), "")
	}
	for i := range c.records {
		link := c.record(t, i).RotatedTo
		if link != "" && !storage.IsHandleKey(link) {
			link = storage.HandleKey(storage.HandleKindRefreshToken, link)
		}
		move(i, storage.HandleKey(storage.HandleKindRefreshToken, chainHandle(i)), link)
	}
}

// The records and links move to their hashed form before each store call of a
// replay in turn, also when the first walk is interrupted and a second one goes
// on. The newest token never stays valid.
func TestReplayRevocationDuringAMigration(t *testing.T) {
	t.Parallel()
	const records = 6
	for modeName, mode := range map[string]storage.HandleStorage{"handles written": storage.HandleStorageRaw, "hashes written": storage.HandleStorageHashed} {
		for name, interrupted := range map[string]bool{"one walk": false, "interrupted walk": true} {
			t.Run(modeName+", "+name, func(t *testing.T) {
				t.Parallel()
				for step := 0; ; step++ {
					c := newTokenChain(t, records, chainForms(records)["handles"])
					service := c.service(mode, services.RefreshTokenMarkedOnRedemption)
					calls, migrated := 0, false
					migrate := func() {
						if calls == step {
							c.migrate(t)
							migrated = true
						}
						calls++
					}
					failing := interrupted
					c.store.beforeGet = func(_ context.Context, key string) error {
						migrate()
						if failing && handlekey.SameRefreshToken(key) == handlekey.SameRefreshToken(chainHandle(records-2)) {
							return &echoingStoreError{handle: key}
						}
						return nil
					}
					c.store.beforeUpdate = func(context.Context, string, *models.RefreshToken) error {
						migrate()
						return nil
					}

					if interrupted {
						outcome, err := c.replay(t, holderContext, service)
						require.Equal(t, outcomeServerError, outcome, "step %d: %v", step, err)
						require.Equal(t, handlekey.SameRefreshToken(chainHandle(records-2)), handlekey.SameRefreshToken(c.record(t, 0).RotatedTo), "step %d", step)
						failing = false
						if migrated {
							// Every record has its hashed key by now.
							service = c.service(storage.HandleStorageHashedOnly, services.RefreshTokenMarkedOnRedemption)
						}
					}
					outcome, err := c.replay(t, holderContext, service)
					require.Equal(t, outcomeInvalidGrant, outcome, "step %d: %v", step, err)
					require.True(t, c.newestRevoked(t), "step %d: the newest token is still valid", step)
					c.requireNoKeyLogged(t)
					if !migrated {
						return // the replay ended before this step
					}
				}
			})
		}
	}
}

// After a change back to kept handles the newest token of an old chain is
// updated in place by every refresh. A replay revokes it all the same.
func TestReplayRevocationAgainstSteadyRefreshes(t *testing.T) {
	t.Parallel()
	const records = 2

	// The record moves on before each of many attempts to mark it.
	t.Run("every attempt overtaken", func(t *testing.T) {
		t.Parallel()
		const overtaken = 5 * maxConflictRereads
		c := newTokenChain(t, records, chainForms(records)["hashes"])
		attempts := 0
		c.store.beforeUpdate = func(ctx context.Context, key string, token *models.RefreshToken) error {
			if key != c.key(records-1) || attempts == overtaken {
				return nil
			}
			attempts++
			newest := c.record(t, records-1)
			return c.store.RefreshTokenStore.UpdateRefreshToken(ctx, key, newest, newest.Version)
		}
		outcome, err := c.replay(t, holderContext, c.service(storage.HandleStorageHashed, services.RefreshTokenKeptOnRedemption))
		require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
		require.Equal(t, overtaken, attempts)
		require.True(t, c.newestRevoked(t))
	})

	t.Run("50 refreshing at once", func(t *testing.T) {
		t.Parallel()
		const replays, refreshing = 40, 50
		synctest.Test(t, func(t *testing.T) {
			for range replays {
				c := newTokenChain(t, records, chainForms(records)["hashes"])
				service := c.service(storage.HandleStorageHashed, services.RefreshTokenKeptOnRedemption)
				delay := func() { time.Sleep(time.Millisecond + rand.N(time.Millisecond)) }
				c.store.beforeGet = func(context.Context, string) error { delay(); return nil }
				c.store.beforeUpdate = func(context.Context, string, *models.RefreshToken) error { delay(); return nil }
				var refreshed atomic.Int64
				stop := make(chan struct{})
				var wg sync.WaitGroup
				for range refreshing {
					wg.Go(func() {
						for {
							select {
							case <-stop:
								return
							default:
							}
							_, outcome, err := redeem(t, service, chainHandle(records-1), c.client)
							switch outcome {
							case outcomeIssued:
								refreshed.Add(1)
							case outcomeInvalidGrant:
								return
							default:
								t.Errorf("refresh: %s (%v)", outcome, err)
								return
							}
						}
					})
				}
				time.Sleep(20 * time.Millisecond)

				outcome, err := c.replay(t, holderContext, service)
				close(stop)
				wg.Wait()

				require.Equal(t, outcomeInvalidGrant, outcome, "%v", err)
				require.NotZero(t, refreshed.Load())
				require.True(t, c.newestRevoked(t))
				requireRefused(t, service, chainHandle(records-1), c.client)
			}
		})
	})
}

// Conflicts on a record that never moves on are a fault of the store, which
// ends the walk after a few attempts and not only when its time is up.
func TestReplayRevocationStopsAtUnmovedConflicts(t *testing.T) {
	t.Parallel()
	const records = 3
	c := newTokenChain(t, records, chainForms(records)["hashes"])
	attempts := 0
	c.store.beforeUpdate = func(_ context.Context, key string, _ *models.RefreshToken) error {
		if key != c.key(records-1) {
			return nil
		}
		attempts++
		return storage.ErrVersionConflict
	}
	outcome, err := c.replay(t, holderContext, c.marking())
	require.Equal(t, outcomeServerError, outcome, "%v", err)
	require.Equal(t, maxConflictRereads, attempts)
	require.False(t, c.newestRevoked(t))
	require.Equal(t, c.key(records-1), c.record(t, 0).RotatedTo, "the link has moved to the token still valid")
}
