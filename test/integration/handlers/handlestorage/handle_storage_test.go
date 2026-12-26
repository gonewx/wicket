// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlestorage

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// Whoever reads the stores obtains nothing the endpoints accept: not under any
// choice, and neither before nor after the records moved to their hashed keys.
func TestStoredKeysAreRefusedAtEveryEndpoint(t *testing.T) {
	for issued, issuedMode := range modes {
		for name, mode := range modes {
			if issuedMode == storage.HandleStorageRaw && mode == storage.HandleStorageHashedOnly {
				continue // the records are found after the migration only, see below
			}
			t.Run("issued "+issued+", used "+name, func(t *testing.T) {
				stores := newTables()
				g := newHost(t, stores, issuedMode).obtain(t)
				user := newHost(t, stores, mode)
				user.requireRefused(t, g.keys())
				// The records the keys belong to are there and still usable.
				user.requireUsable(t, g)
			})
		}
	}
	for name, mode := range modes {
		t.Run("migrated, used "+name, func(t *testing.T) {
			stores := newTables()
			g := newHost(t, stores, storage.HandleStorageRaw).obtain(t)
			stores.migrate(g)
			user := newHost(t, stores, mode)
			user.requireRefused(t, g.keys())
			user.requireUsable(t, g)
		})
	}
	// While each record moves between two calls of the stores.
	for name, mode := range map[string]storage.HandleStorage{"hashed": storage.HandleStorageHashed, "raw": storage.HandleStorageRaw} {
		t.Run("during the migration, used "+name, func(t *testing.T) {
			stores := newTables()
			g := newHost(t, stores, storage.HandleStorageRaw).obtain(t)
			user := newHost(t, stores, mode)
			migrate := func(string) { stores.migrate(g) }
			for _, table := range []*table{&stores.codes.table, &stores.refresh.table, &stores.reference.table, &stores.devices.table} {
				table.setBefore(migrate)
			}
			user.requireRefused(t, g.keys())
			user.requireUsable(t, g)
		})
	}
}

// Neither the stores, the distributed cache nor the log receive a handle, and
// the log does not name a stored key either.
func TestStoreReceivesNoHandle(t *testing.T) {
	for _, name := range []string{"hashed", "hashed only"} {
		t.Run(name, func(t *testing.T) {
			stores := newTables()
			h := newHost(t, stores, modes[name])
			g := h.obtain(t)
			rotated, renewed := h.token(t, redeemRefresh(g.refresh))
			require.True(t, h.active(t, renewed))
			require.NoError(t, h.approve(g.userCode))
			deviceRefresh, deviceAccess := h.token(t, pollDevice(g.deviceCode))
			codeRefresh, codeAccess := h.token(t, redeemCode(g.code))
			_, records := stores.refresh.written()
			require.Contains(t, strings.Join(records, "\n"), storage.HandleKey(storage.HandleKindRefreshToken, rotated),
				"the redeemed refresh token links to its successor")
			// A replay and refused requests are logged.
			h.requireInvalidGrant(t, redeemRefresh(g.refresh))
			h.requireInvalidGrant(t, redeemCode(g.code))
			h.requireInvalidGrant(t, redeemRefresh(rotated))
			h.requireInvalidGrant(t, pollDevice(g.deviceCode))
			h.revoke(t, codeRefresh, "")
			h.revoke(t, deviceAccess, "")

			handles := append(g.handles(), rotated, renewed, deviceRefresh, deviceAccess, codeRefresh, codeAccess)
			stores.requireNoHandle(t, handles...)
			logs := h.logs.String()
			require.Contains(t, logs, "Consumed refresh token presented again by its client")
			for _, handle := range handles {
				require.NotContains(t, logs, handle)
			}
			require.NotContains(t, logs, storage.HandleKeyPrefix)
			cached := h.cache.String()
			require.Contains(t, cached, storage.HandleKey(storage.HandleKindDeviceCode, g.deviceCode), "the polls are throttled")
			for _, handle := range handles {
				require.NotContains(t, cached, handle)
			}
		})
	}
}

// Servers of different choices over the same stores accept each other's
// grants, except that a server that only knows hashed keys misses the records
// of one that stores handles.
func TestHandleStorageMixedInstances(t *testing.T) {
	for issued, issuedMode := range modes {
		for used, usedMode := range modes {
			t.Run("issued "+issued+", used "+used, func(t *testing.T) {
				stores := newTables()
				a, b := newHost(t, stores, issuedMode), newHost(t, stores, usedMode)
				if issuedMode == storage.HandleStorageRaw && usedMode == storage.HandleStorageHashedOnly {
					g := a.obtain(t)
					b.requireRefused(t, g)
					a.requireUsable(t, g)
					return
				}
				b.requireUsable(t, a.obtain(t))

				// Rotated by b, replayed at a and at b: the successor is revoked.
				for _, replayed := range []*host{a, b} {
					if issuedMode == storage.HandleStorageHashedOnly && usedMode == storage.HandleStorageRaw {
						break // a does not find what b stored
					}
					refresh, _ := a.token(t, redeemCode(a.code(t)))
					successor, _ := b.token(t, redeemRefresh(refresh))
					replayed.requireInvalidGrant(t, redeemRefresh(refresh))
					b.requireInvalidGrant(t, redeemRefresh(successor))
				}

				// Revoked by b.
				g := a.obtain(t)
				b.revoke(t, g.access, wicket.TokenTypeHintsAccessToken)
				require.False(t, a.active(t, g.access))
				require.False(t, b.active(t, g.access))
				b.revoke(t, g.refresh, wicket.TokenTypeHintsRefreshToken)
				a.requireInvalidGrant(t, redeemRefresh(g.refresh))
				b.requireInvalidGrant(t, redeemRefresh(g.refresh))

				// Refused by b, polled at a.
				require.NoError(t, b.verification(func(ctx context.Context, service services.DeviceFlowInteractionService) error {
					return service.Deny(ctx, g.userCode)
				}))
				got := a.post(t, integration_common.TokenEndpoint, clientId, pollDevice(g.deviceCode))
				require.Equal(t, "access_denied", got.get("error"), got.body)
			})
		}
	}
}

// Of concurrent redemptions of one handle by servers of different choices
// exactly one succeeds, also while the record moves to its hashed key.
func TestConcurrentRedemptionAcrossHandleStorage(t *testing.T) {
	const rounds, callers = 8, 6
	for name, migrating := range map[string]bool{"records at rest": false, "records moving": true} {
		t.Run(name, func(t *testing.T) {
			stores := newTables()
			hosts := []*host{newHost(t, stores, storage.HandleStorageRaw), newHost(t, stores, storage.HandleStorageHashed)}
			for round := range rounds {
				g := hosts[round%2].obtain(t)
				require.NoError(t, hosts[round%2].approve(g.userCode))
				for kind, form := range map[string]url.Values{
					"code": redeemCode(g.code), "refresh token": redeemRefresh(g.refresh), "device code": pollDevice(g.deviceCode),
				} {
					start := make(chan struct{})
					answers, errs := make([]answer, callers), make([]error, callers)
					var wg sync.WaitGroup
					for i := range callers {
						wg.Go(func() {
							<-start
							answers[i], errs[i] = hosts[i%2].send(integration_common.TokenEndpoint, clientId, form)
						})
					}
					if migrating {
						wg.Go(func() {
							<-start
							stores.migrate(g)
						})
					}
					close(start)
					wg.Wait()
					succeeded := 0
					for i := range callers {
						require.NoError(t, errs[i])
						if answers[i].status == http.StatusOK {
							succeeded++
							continue
						}
						require.Equal(t, "invalid_grant", answers[i].get("error"), "%s: %s", kind, answers[i].body)
					}
					require.Equal(t, 1, succeeded, "%s: redemptions that succeeded", kind)
				}
			}
		})
	}
}

// A replayed refresh token revokes its successor whichever form its record and
// its link have. Only a server that knows no handles as keys misses the
// records, and the links, of one that stored them.
func TestReplayRevokesAcrossLinkForms(t *testing.T) {
	for name, form := range map[string]struct {
		rotatedBy       storage.HandleStorage
		migrate, link   bool
		hashedOnlyFinds bool
	}{
		"record and link hold handles":       {rotatedBy: storage.HandleStorageRaw},
		"hashed link in an unhashed record":  {rotatedBy: storage.HandleStorageHashed},
		"migrated record with a hashed link": {rotatedBy: storage.HandleStorageHashed, migrate: true, hashedOnlyFinds: true},
		"migrated record, link still raw":    {rotatedBy: storage.HandleStorageRaw, migrate: true},
		"migrated record and migrated link":  {rotatedBy: storage.HandleStorageRaw, migrate: true, link: true, hashedOnlyFinds: true},
	} {
		for used, mode := range modes {
			t.Run(name+", replayed at "+used, func(t *testing.T) {
				stores := newTables()
				issuing := newHost(t, stores, storage.HandleStorageRaw)
				redeemed, _ := issuing.token(t, redeemCode(issuing.code(t)))
				rotating := issuing
				if form.rotatedBy != storage.HandleStorageRaw {
					rotating = newHost(t, stores, form.rotatedBy)
				}
				successor, _ := rotating.token(t, redeemRefresh(redeemed))
				require.Equal(t, form.rotatedBy == storage.HandleStorageRaw, stores.refresh.record(t, redeemed).RotatedTo == successor)
				if form.link {
					// A hashed link does not lead to a record still stored under
					// its handle, so keys move before links.
					stores.refresh.migrate(successor, true)
				}
				if form.migrate {
					stores.refresh.migrate(redeemed, form.link)
				}

				newHost(t, stores, mode).requireInvalidGrant(t, redeemRefresh(redeemed))

				if mode == storage.HandleStorageHashedOnly && !form.hashedOnlyFinds {
					issuing.token(t, redeemRefresh(successor))
					return
				}
				issuing.requireInvalidGrant(t, redeemRefresh(successor))
			})
		}
	}
}

// The store applied the redemption but reported a failure, and the migration
// rewrote the link before the server read it again: the link still names the
// successor, which the client receives.
func TestReportedFailureOfAnAppliedRedemptionDuringMigration(t *testing.T) {
	stores := newTables()
	raw := newHost(t, stores, storage.HandleStorageRaw)
	redeemed, _ := raw.token(t, redeemCode(raw.code(t)))
	stores.refresh.updated = func(key string, token *storage_models.RefreshToken) error {
		stores.refresh.updated = nil
		stores.refresh.migrate(token.RotatedTo, true)
		stores.refresh.migrate(key, true)
		return errors.New("connection reset")
	}
	successor, _ := raw.token(t, redeemRefresh(redeemed))
	require.Equal(t, storage.HandleKey(storage.HandleKindRefreshToken, successor), stores.refresh.record(t, redeemed).RotatedTo)
	raw.token(t, redeemRefresh(successor))
}

// Links of both forms that lead back to a token walked past end the walk.
func TestReplayStopsAtACycleOfBothLinkForms(t *testing.T) {
	stores := newTables()
	raw, hashed := newHost(t, stores, storage.HandleStorageRaw), newHost(t, stores, storage.HandleStorageHashed)
	first, _ := raw.token(t, redeemCode(raw.code(t)))
	second, _ := raw.token(t, redeemRefresh(first))
	third, _ := hashed.token(t, redeemRefresh(second))
	hashed.token(t, redeemRefresh(third))
	last := stores.refresh.record(t, third)
	last.RotatedTo = second
	key := storage.HandleKey(storage.HandleKindRefreshToken, third)
	require.NoError(t, stores.refresh.RefreshTokenStore.UpdateRefreshToken(context.Background(), key, last, last.Version))
	stores.refresh.migrate(second, true)

	hashed.requireInvalidGrant(t, redeemRefresh(first))
	require.Contains(t, hashed.logs.String(), "stopped at a cycle in the rotation links")
}

func TestHashedOnlyRefusesUnhashedRecords(t *testing.T) {
	stores := newTables()
	raw := newHost(t, stores, storage.HandleStorageRaw)
	hashedOnly := newHost(t, stores, storage.HandleStorageHashedOnly)
	g := raw.obtain(t)
	hashedOnly.requireRefused(t, g)
	stores.migrate(g)
	hashedOnly.requireUsable(t, g)
}

// A revocation that meets the migration of the same record never leaves the
// token usable: the record moves before each store call of the revocation in
// turn.
func TestRevocationDuringMigration(t *testing.T) {
	for name, mode := range map[string]storage.HandleStorage{"hashed": storage.HandleStorageHashed, "raw": storage.HandleStorageRaw} {
		t.Run(name, func(t *testing.T) {
			stores := newTables()
			raw, revoking := newHost(t, stores, storage.HandleStorageRaw), newHost(t, stores, mode)

			// interleave repeats act on fresh tokens. The migration act arms
			// runs before the first call of table, on the next round before
			// the second, until act makes fewer calls.
			interleave := func(t *testing.T, table *table, act func(t *testing.T, arm func(migrate func()))) {
				t.Helper()
				for move := 0; ; move++ {
					require.Less(t, move, 40, "the revocation does not end")
					calls := 0
					act(t, func(migrate func()) {
						table.setBefore(func(string) {
							if calls == move {
								migrate()
							}
							calls++
						})
					})
					if calls <= move {
						require.Greater(t, move, 1, "no store call was interleaved")
						return
					}
				}
			}

			t.Run("refresh token", func(t *testing.T) {
				interleave(t, &stores.refresh.table, func(t *testing.T, arm func(func())) {
					refresh, _ := raw.token(t, redeemCode(raw.code(t)))
					arm(func() { stores.refresh.migrate(refresh, true) })
					revoking.revoke(t, refresh, wicket.TokenTypeHintsRefreshToken)
					stores.refresh.setBefore(nil)
					stores.refresh.migrate(refresh, true)
					for _, h := range []*host{raw, revoking} {
						h.requireInvalidGrant(t, redeemRefresh(refresh))
					}
				})
			})
			t.Run("reference token", func(t *testing.T) {
				interleave(t, &stores.reference.table, func(t *testing.T, arm func(func())) {
					_, access := raw.token(t, redeemCode(raw.code(t)))
					arm(func() { stores.reference.migrate(access) })
					revoking.revoke(t, access, wicket.TokenTypeHintsAccessToken)
					stores.reference.setBefore(nil)
					stores.reference.migrate(access)
					for _, h := range []*host{raw, revoking} {
						require.False(t, h.active(t, access))
					}
				})
			})
			t.Run("replayed refresh token", func(t *testing.T) {
				interleave(t, &stores.refresh.table, func(t *testing.T, arm func(func())) {
					redeemed, _ := raw.token(t, redeemCode(raw.code(t)))
					successor, _ := raw.token(t, redeemRefresh(redeemed))
					arm(func() {
						stores.refresh.migrate(redeemed, false)
						stores.refresh.migrate(successor, false)
					})
					revoking.requireInvalidGrant(t, redeemRefresh(redeemed))
					stores.refresh.setBefore(nil)
					stores.refresh.migrate(redeemed, true)
					stores.refresh.migrate(successor, true)
					for _, h := range []*host{raw, revoking} {
						h.requireInvalidGrant(t, redeemRefresh(successor))
					}
				})
			})
		})
	}
}

// Many revocations run beside a migration of all records.
func TestConcurrentRevocationDuringMigration(t *testing.T) {
	const tokens = 24
	stores := newTables()
	raw, hashed := newHost(t, stores, storage.HandleStorageRaw), newHost(t, stores, storage.HandleStorageHashed)
	refresh, access := make([]string, tokens), make([]string, tokens)
	for i := range tokens {
		refresh[i], access[i] = raw.token(t, redeemCode(raw.code(t)))
	}
	start := make(chan struct{})
	answers, errs := make([]answer, 2*tokens), make([]error, 2*tokens)
	var wg sync.WaitGroup
	for i := range tokens {
		h := []*host{raw, hashed}[i%2]
		wg.Go(func() {
			<-start
			answers[2*i], errs[2*i] = h.send(integration_common.RevocationEndpoint, clientId, url.Values{"token": {access[i]}, "token_type_hint": {wicket.TokenTypeHintsAccessToken}})
			answers[2*i+1], errs[2*i+1] = h.send(integration_common.RevocationEndpoint, clientId, url.Values{"token": {refresh[i]}, "token_type_hint": {wicket.TokenTypeHintsRefreshToken}})
		})
	}
	wg.Go(func() {
		<-start
		for i := range tokens {
			stores.refresh.migrate(refresh[i], true)
			stores.reference.migrate(access[i])
		}
	})
	close(start)
	wg.Wait()
	for i := range answers {
		require.NoError(t, errs[i])
		require.Equal(t, http.StatusOK, answers[i].status, answers[i].body)
	}
	for i := range tokens {
		for _, h := range []*host{raw, hashed} {
			require.False(t, h.active(t, access[i]))
			h.requireInvalidGrant(t, redeemRefresh(refresh[i]))
		}
	}
}

type fixedUserCode string

func (c fixedUserCode) Generate() string        { return string(c) }
func (c fixedUserCode) GetUserCodeType() string { return "fixed" }
func (c fixedUserCode) GetRetryLimit() int      { return 1 }

// User codes a store might take for a hashed key are stored under their hash
// whatever the choice, and work.
func TestCustomUserCodesWork(t *testing.T) {
	for name, mode := range modes {
		for _, userCode := range []string{"票据-1", "myWicket-H1-abc"} {
			t.Run(name+", "+userCode, func(t *testing.T) {
				stores := newTables()
				h := newHost(t, stores, mode, func(p *integration_common.WicketPipeline) {
					p.Clients[0].UserCodeType = "fixed"
					p.Root.ServerConfig().SetUserCodeGenerators([]services.UserCodeGenerator{fixedUserCode(userCode)})
				})
				deviceCode, issued := h.device(t)
				require.Equal(t, userCode, issued)
				require.NoError(t, h.verification(func(ctx context.Context, service services.DeviceFlowInteractionService) error {
					_, err := service.GetAuthorizationContext(ctx, userCode)
					return err
				}))
				require.NoError(t, h.approve(userCode))
				h.token(t, pollDevice(deviceCode))
				keys, _ := stores.devices.written()
				require.NotContains(t, keys, userCode)
			})
		}
	}
}

// The log tells which kinds of grants stored under their handles are still in
// use, once an hour each, without naming the handle or its key.
func TestUnhashedHandlesInUseAreLogged(t *testing.T) {
	const message = "Grant stored under its unhashed handle was used"
	stores := newTables()
	raw, hashed := newHost(t, stores, storage.HandleStorageRaw), newHost(t, stores, storage.HandleStorageHashed)
	for range 2 {
		g := raw.obtain(t)
		hashed.requireUsable(t, g)
		for _, handle := range g.handles() {
			require.NotContains(t, hashed.logs.String(), handle)
		}
	}
	require.NotContains(t, raw.logs.String(), message)
	lines := []string{}
	for _, line := range strings.Split(hashed.logs.String(), "\n") {
		if strings.Contains(line, message) {
			require.Contains(t, line, "level=INFO")
			lines = append(lines, line[strings.LastIndex(line, "kind="):])
		}
	}
	require.ElementsMatch(t, []string{"kind=authorization_code", "kind=refresh_token", "kind=reference_token", "kind=device_code"}, lines)
	require.NotContains(t, hashed.logs.String(), storage.HandleKeyPrefix)
}
