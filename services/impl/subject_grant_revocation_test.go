// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
)

// The stores of a revocation by subject, in the order it asks them.
const (
	userConsents       = "user consents"
	authorizationCodes = "authorization codes"
	deviceCodes        = "device codes"
	cibaRequests       = "backchannel authentication requests"
	refreshTokens      = "refresh tokens"
	referenceTokens    = "reference tokens"
	persistedGrants    = "persisted grants"
)

var subjectStoreOrder = []string{userConsents, authorizationCodes, deviceCodes, cibaRequests, refreshTokens, referenceTokens, persistedGrants}

// subjectScopes are the two scopes of a revocation of alice, by client id.
var subjectScopes = map[string]string{"every client": "", "one client": "client-x"}

// subjectGrantStores are the in-memory stores with a record of every removal
// the service asks for, as "<store>: <subject>/<client>". The stores the test
// names in fail refuse the removal.
type subjectGrantStores struct {
	codes     storage.AuthorizationCodeStore
	devices   storage.DeviceFlowStore
	requests  storage.BackchannelAuthenticationRequestStore
	refresh   storage.RefreshTokenStore
	reference storage.ReferenceTokenStore
	consents  storage.UserConsentStore
	persisted storage.PersistedGrantStore

	mu    sync.Mutex
	calls []string
	fail  map[string]error
	// cancelled is set once a store was given a cancelled context.
	cancelled bool
}

func (s *subjectGrantStores) called(ctx context.Context, store, subjectId, clientId string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, store+": "+subjectId+"/"+clientId)
	s.cancelled = s.cancelled || ctx.Err() != nil
	return s.fail[store]
}

type subjectCodeStore struct {
	storage.AuthorizationCodeStore
	s *subjectGrantStores
}

func (c subjectCodeStore) RemoveAuthorizationCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	if err := c.s.called(ctx, authorizationCodes, subjectId, ""); err != nil {
		return 0, err
	}
	return c.AuthorizationCodeStore.RemoveAuthorizationCodesBySubject(ctx, subjectId)
}

func (c subjectCodeStore) RemoveAuthorizationCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if err := c.s.called(ctx, authorizationCodes, subjectId, clientId); err != nil {
		return 0, err
	}
	return c.AuthorizationCodeStore.RemoveAuthorizationCodesBySubjectAndClient(ctx, subjectId, clientId)
}

type subjectDeviceStore struct {
	storage.DeviceFlowStore
	s *subjectGrantStores
}

func (d subjectDeviceStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	if err := d.s.called(ctx, deviceCodes, subjectId, ""); err != nil {
		return 0, err
	}
	return d.DeviceFlowStore.RemoveDeviceCodesBySubject(ctx, subjectId)
}

func (d subjectDeviceStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if err := d.s.called(ctx, deviceCodes, subjectId, clientId); err != nil {
		return 0, err
	}
	return d.DeviceFlowStore.RemoveDeviceCodesBySubjectAndClient(ctx, subjectId, clientId)
}

type subjectRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
	s *subjectGrantStores
}

func (r subjectRequestStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	if err := r.s.called(ctx, cibaRequests, subjectId, ""); err != nil {
		return 0, err
	}
	return r.BackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequestsBySubject(ctx, subjectId)
}

func (r subjectRequestStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if err := r.s.called(ctx, cibaRequests, subjectId, clientId); err != nil {
		return 0, err
	}
	return r.BackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx, subjectId, clientId)
}

type subjectRefreshStore struct {
	storage.RefreshTokenStore
	s *subjectGrantStores
}

func (r subjectRefreshStore) RemoveRefreshTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	if err := r.s.called(ctx, refreshTokens, subjectId, ""); err != nil {
		return 0, err
	}
	return r.RefreshTokenStore.RemoveRefreshTokensBySubject(ctx, subjectId)
}

func (r subjectRefreshStore) RemoveRefreshTokensBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	if err := r.s.called(ctx, refreshTokens, subjectId, clientId); err != nil {
		return 0, err
	}
	return r.RefreshTokenStore.RemoveRefreshTokensBySubjectAndClient(ctx, subjectId, clientId)
}

type subjectReferenceStore struct {
	storage.ReferenceTokenStore
	s *subjectGrantStores
}

func (r subjectReferenceStore) RemoveReferenceTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	if err := r.s.called(ctx, referenceTokens, subjectId, ""); err != nil {
		return 0, err
	}
	return r.ReferenceTokenStore.RemoveReferenceTokensBySubject(ctx, subjectId)
}

func (r subjectReferenceStore) RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error {
	if err := r.s.called(ctx, referenceTokens, subjectId, clientId); err != nil {
		return err
	}
	return r.ReferenceTokenStore.RemoveReferenceTokens(ctx, subjectId, clientId)
}

type subjectConsentStore struct {
	storage.UserConsentStore
	s *subjectGrantStores
}

func (c subjectConsentStore) RemoveUserConsentsBySubject(ctx context.Context, subjectId string) (int, error) {
	if err := c.s.called(ctx, userConsents, subjectId, ""); err != nil {
		return 0, err
	}
	return c.UserConsentStore.RemoveUserConsentsBySubject(ctx, subjectId)
}

func (c subjectConsentStore) RemoveUserConsent(ctx context.Context, subjectId, clientId string) error {
	if err := c.s.called(ctx, userConsents, subjectId, clientId); err != nil {
		return err
	}
	return c.UserConsentStore.RemoveUserConsent(ctx, subjectId, clientId)
}

type subjectPersistedStore struct {
	storage.PersistedGrantStore
	s *subjectGrantStores
}

func (p subjectPersistedStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if want := (storage.PersistedGrantFilter{SubjectId: filter.SubjectId, ClientId: filter.ClientId}); !reflect.DeepEqual(*filter, want) {
		return fmt.Errorf("the filter names more than a subject and a client: %+v", *filter)
	}
	if err := p.s.called(ctx, persistedGrants, filter.SubjectId, filter.ClientId); err != nil {
		return err
	}
	return p.PersistedGrantStore.RemoveAll(ctx, filter)
}

func userWithSubject(subjectId string) *claims.ClaimsPrincipal {
	return &claims.ClaimsPrincipal{Identities: []*claims.ClaimsIdentity{claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subjectId))}),
	)}}
}

// subjectGrantOwners are the owners of the stored records: one record per
// store for each. A record of the last owner names no user.
var subjectGrantOwners = [][2]string{{"alice", "client-x"}, {"alice", "client-y"}, {"bob", "client-x"}, {"", "client-x"}}

func ownerKey(owner [2]string) string { return owner[0] + "/" + owner[1] }

func newSubjectGrantStores(t *testing.T) *subjectGrantStores {
	t.Helper()
	s := &subjectGrantStores{
		codes: storage_impl.NewAuthorizationCodeStore(), devices: storage_memory.NewMemoryDeviceFlowStore(),
		requests: storage_memory.NewMemoryBackchannelAuthenticationRequestStore(),
		refresh:  storage_impl.NewRefreshTokenStore(), reference: storage_impl.NewReferenceTokenStore(),
		consents: storage_impl.NewUserConsentStore(), persisted: storage_memory.NewMemoryPersistedGrantStore(),
	}
	ctx := context.Background()
	for _, owner := range subjectGrantOwners {
		subjectId, clientId, key := owner[0], owner[1], ownerKey(owner)
		var user *claims.ClaimsPrincipal
		if subjectId != "" {
			user = userWithSubject(subjectId)
		}
		require.NoError(t, s.codes.StoreAuthorizationCode(ctx, key, &models.AuthorizationCode{ClientId: clientId, Subject: user}))
		require.NoError(t, s.devices.StoreDeviceAuthorization(ctx, key, "user:"+key, &models.DeviceCode{ClientId: clientId, Subject: user}))
		require.NoError(t, s.requests.StoreBackchannelAuthenticationRequest(ctx, key, &models.BackchannelAuthenticationRequest{
			RequestId: key, ClientId: clientId, SubjectId: "hint", Subject: user, Status: models.BackchannelAuthenticationRequestStatusPending,
		}))
		refresh := models.NewRefreshToken()
		refresh.ClientId, refresh.Subject = clientId, user
		require.NoError(t, s.refresh.StoreRefreshToken(ctx, key, refresh))
		require.NoError(t, s.reference.StoreReferenceToken(ctx, key, &models.Token{ClientId: clientId, Claims: user.Claims()}))
		if subjectId != "" {
			require.NoError(t, s.consents.StoreUserConsent(ctx, &models.Consent{SubjectId: subjectId, ClientId: clientId}))
		}
		require.NoError(t, s.persisted.Store(ctx, &models.PersistedGrant{Key: key, SubjectId: subjectId, ClientId: clientId}))
	}
	return s
}

func (s *subjectGrantStores) service(logger *slog.Logger) *PersistedGrantService {
	return NewPersistedGrantService(
		subjectCodeStore{s.codes, s}, subjectDeviceStore{s.devices, s}, subjectRequestStore{s.requests, s}, subjectRefreshStore{s.refresh, s},
		subjectReferenceStore{s.reference, s}, subjectConsentStore{s.consents, s}, subjectPersistedStore{s.persisted, s},
		logger,
	)
}

// left lists, per store, the owners whose record is still stored.
func (s *subjectGrantStores) left(t *testing.T) map[string][]string {
	t.Helper()
	ctx := context.Background()
	out := map[string][]string{}
	for _, owner := range subjectGrantOwners {
		key := ownerKey(owner)
		_, code := s.codes.GetAuthorizationCode(ctx, key)
		_, device := s.devices.FindByDeviceCode(ctx, key)
		_, request := s.requests.FindBackchannelAuthenticationRequest(ctx, key)
		_, refresh := s.refresh.GetRefreshToken(ctx, key)
		_, reference := s.reference.GetReferenceToken(ctx, key)
		_, consent := s.consents.GetUserConsent(ctx, owner[0], owner[1])
		_, persisted := s.persisted.Get(ctx, key)
		for store, err := range map[string]error{
			authorizationCodes: code, deviceCodes: device, cibaRequests: request, refreshTokens: refresh,
			referenceTokens: reference, userConsents: consent, persistedGrants: persisted,
		} {
			if err == nil {
				out[store] = append(out[store], key)
				continue
			}
			require.ErrorIs(t, err, storage.ErrNotFound)
		}
	}
	return out
}

// requireLeft compares what is left in every store with want. It goes through
// the stores rather than through what left found, so that a store emptied
// altogether is noticed.
func (s *subjectGrantStores) requireLeft(t *testing.T, want func(store string) []string) {
	t.Helper()
	left := s.left(t)
	for _, store := range subjectStoreOrder {
		require.Equal(t, want(store), left[store], store)
	}
}

// afterRevocation is what left lists once the grants of alice have been
// revoked for clientId, or for every client when it is empty.
func afterRevocation(store, clientId string) []string {
	var out []string
	if clientId != "" {
		out = append(out, "alice/client-y")
	}
	out = append(out, "bob/client-x")
	if store != userConsents {
		out = append(out, "/client-x")
	}
	return out
}

func beforeRevocation(store string) []string {
	return append([]string{"alice/client-x"}, afterRevocation(store, "client-x")...)
}

// removals are the calls of one revocation of alice for clientId that asks
// for the refresh tokens rounds times.
func removals(clientId string, rounds int) []string {
	var out []string
	for _, store := range subjectStoreOrder {
		times := 1
		if store == refreshTokens {
			times = rounds
		}
		for range times {
			out = append(out, store+": alice/"+clientId)
		}
	}
	return out
}

func TestSubjectGrantRevocationRemovesTheGrantsInOrder(t *testing.T) {
	t.Parallel()
	for name, clientId := range subjectScopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stores := newSubjectGrantStores(t)
			logger, logs := storeErrRedactionTokensLogger()

			require.NoError(t, stores.service(logger).RemoveAllGrantsAsync(context.Background(), "alice", clientId, ""))

			require.Equal(t, removals(clientId, 3), stores.calls)
			stores.requireLeft(t, func(store string) []string { return afterRevocation(store, clientId) })
			line := logs.String()
			require.Equal(t, 1, strings.Count(line, "\n"), line)
			require.Contains(t, line, `level=INFO msg="Revoked the grants of a subject"`)
			require.Contains(t, line, "subjectId=alice")
			require.NotContains(t, line, "failures=")
			if clientId == "" {
				for _, want := range []string{"userConsents=2", "authorizationCodes=2", "deviceCodes=2 backchannelAuthenticationRequests=2 refreshTokens=2", "referenceTokens=2"} {
					require.Contains(t, line, want)
				}
				require.NotContains(t, line, "client_id")
				return
			}
			for _, want := range []string{"client_id=client-x", "authorizationCodes=1", "deviceCodes=1 backchannelAuthenticationRequests=1 refreshTokens=1"} {
				require.Contains(t, line, want)
			}
			// The ports do not report these counts for one client.
			require.NotContains(t, line, "userConsents")
			require.NotContains(t, line, "referenceTokens")
		})
	}
}

func TestSubjectGrantRevocationRefusesAnInvalidScope(t *testing.T) {
	t.Parallel()
	for _, subjectId := range []string{"", "alice"} {
		for _, clientId := range []string{"", "client-x"} {
			for _, sessionId := range []string{"", "session-1"} {
				if subjectId != "" && sessionId == "" {
					continue
				}
				t.Run(fmt.Sprintf("subject %q, client %q, session %q", subjectId, clientId, sessionId), func(t *testing.T) {
					t.Parallel()
					stores := newSubjectGrantStores(t)
					logger, logs := storeErrRedactionTokensLogger()

					err := stores.service(logger).RemoveAllGrantsAsync(context.Background(), subjectId, clientId, sessionId)

					require.ErrorIs(t, err, services.ErrInvalidRevocationScope)
					require.Equal(t, services.ErrInvalidRevocationScope.Error(), err.Error(), "the text repeats no argument")
					require.Empty(t, stores.calls)
					require.Empty(t, logs.String())
					stores.requireLeft(t, beforeRevocation)
				})
			}
		}
	}
}

// The identifiers are not trimmed: a blank subject is a subject like any
// other, which owns nothing here.
func TestSubjectGrantRevocationTakesTheIdentifiersAsGiven(t *testing.T) {
	t.Parallel()
	stores := newSubjectGrantStores(t)
	service := stores.service(nil)

	for _, subjectId := range []string{" ", " alice", "Alice", "ali"} {
		require.NoError(t, service.RemoveAllGrantsAsync(context.Background(), subjectId, "", ""))
		require.NoError(t, service.RemoveAllGrantsAsync(context.Background(), subjectId, "client-x", ""))
	}

	require.Equal(t, userConsents+":  /", stores.calls[0])
	stores.requireLeft(t, beforeRevocation)
}

func TestSubjectGrantRevocationAsksEveryStoreWhenOneFails(t *testing.T) {
	t.Parallel()
	for _, failing := range subjectStoreOrder {
		for name, clientId := range subjectScopes {
			t.Run(failing+", "+name, func(t *testing.T) {
				t.Parallel()
				stores := newSubjectGrantStores(t)
				failure := errors.New("connection to host-1 lost while removing alice")
				stores.fail = map[string]error{failing: failure}
				logger, logs := storeErrRedactionTokensLogger()
				service := stores.service(logger)

				err := service.RemoveAllGrantsAsync(context.Background(), "alice", clientId, "")

				require.ErrorIs(t, err, failure)
				require.NotErrorIs(t, err, services.ErrInvalidRevocationScope)
				require.EqualError(t, err, failing+": *errors.errorString")
				rounds := 3
				if failing == refreshTokens {
					rounds = 1
				}
				require.Equal(t, removals(clientId, rounds), stores.calls)
				stores.requireLeft(t, func(store string) []string {
					if store == failing {
						return beforeRevocation(store)
					}
					return afterRevocation(store, clientId)
				})
				line := logs.String()
				require.Equal(t, 1, strings.Count(line, "\n"), line)
				require.Contains(t, line, `level=ERROR msg="Revoking the grants of a subject failed"`)
				require.Contains(t, line, `failures="`+failing+` (*errors.errorString)"`)
				require.NotContains(t, line, "host-1")

				// The store is back: the same call removes what was left.
				stores.fail = nil
				require.NoError(t, service.RemoveAllGrantsAsync(context.Background(), "alice", clientId, ""))
				stores.requireLeft(t, func(store string) []string { return afterRevocation(store, clientId) })
			})
		}
	}
}

func TestSubjectGrantRevocationListsEveryFailureInOrder(t *testing.T) {
	t.Parallel()
	for name, clientId := range subjectScopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stores := newSubjectGrantStores(t)
			stores.fail = map[string]error{}
			var lines, failures []string
			for _, store := range subjectStoreOrder {
				stores.fail[store] = errors.New(store + " down")
				lines = append(lines, store+": *errors.errorString")
				failures = append(failures, store+" (*errors.errorString)")
			}
			logger, logs := storeErrRedactionTokensLogger()

			err := stores.service(logger).RemoveAllGrantsAsync(context.Background(), "alice", clientId, "")

			require.EqualError(t, err, strings.Join(lines, "\n"))
			for _, failure := range stores.fail {
				require.ErrorIs(t, err, failure)
			}
			require.Contains(t, logs.String(), `failures="`+strings.Join(failures, ", ")+`"`)
			require.Contains(t, logs.String(), "refreshTokens=0", "a failed store counts what it is known to have removed")
			require.Equal(t, removals(clientId, 1), stores.calls)
		})
	}
}

func TestSubjectGrantRevocationMayBeRepeated(t *testing.T) {
	t.Parallel()
	for name, clientId := range subjectScopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stores := newSubjectGrantStores(t)
			service := stores.service(nil)

			var group sync.WaitGroup
			results := make([]error, 8)
			for i := range results {
				group.Go(func() { results[i] = service.RemoveAllGrantsAsync(context.Background(), "alice", clientId, "") })
			}
			group.Wait()
			// Nothing is left to match by now.
			results = append(results, service.RemoveAllGrantsAsync(context.Background(), "alice", clientId, ""))

			for _, err := range results {
				require.NoError(t, err)
			}
			stores.requireLeft(t, func(store string) []string { return afterRevocation(store, clientId) })
		})
	}
}

func TestSubjectGrantRevocationWithoutMatchingGrants(t *testing.T) {
	t.Parallel()
	for name, clientId := range subjectScopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stores := newSubjectGrantStores(t)
			logger, logs := storeErrRedactionTokensLogger()

			require.NoError(t, stores.service(logger).RemoveAllGrantsAsync(context.Background(), "carol", clientId, ""))

			stores.requireLeft(t, beforeRevocation)
			require.Contains(t, logs.String(), "refreshTokens=0")
		})
	}
}

func TestSubjectGrantRevocationIsNotCancelledWithTheRequest(t *testing.T) {
	t.Parallel()
	for name, clientId := range subjectScopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stores := newSubjectGrantStores(t)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			require.NoError(t, stores.service(nil).RemoveAllGrantsAsync(ctx, "alice", clientId, ""))

			require.Equal(t, removals(clientId, 3), stores.calls)
			require.False(t, stores.cancelled, "a store was given the cancelled context")
		})
	}
}

func TestSubjectGrantRevocationReportsAStoreItWasNotGiven(t *testing.T) {
	t.Parallel()
	attributes := map[string]string{
		userConsents: "userConsents=-1", authorizationCodes: "authorizationCodes=-1", deviceCodes: "deviceCodes=-1",
		cibaRequests: "backchannelAuthenticationRequests=-1", refreshTokens: "refreshTokens=-1", referenceTokens: "referenceTokens=-1",
	}
	for _, missing := range subjectStoreOrder {
		for name, clientId := range subjectScopes {
			t.Run(missing+", "+name, func(t *testing.T) {
				t.Parallel()
				stores := newSubjectGrantStores(t)
				logger, logs := storeErrRedactionTokensLogger()
				service := stores.service(logger)
				switch missing {
				case userConsents:
					service.consents = nil
				case authorizationCodes:
					service.codes = nil
				case deviceCodes:
					service.devices = nil
				case cibaRequests:
					service.requests = nil
				case refreshTokens:
					service.refresh = nil
				case referenceTokens:
					service.reference = nil
				case persistedGrants:
					service.persisted = nil
				}

				err := service.RemoveAllGrantsAsync(context.Background(), "alice", clientId, "")

				require.EqualError(t, err, missing+": store is not configured")
				stores.requireLeft(t, func(store string) []string {
					if store == missing {
						return beforeRevocation(store)
					}
					return afterRevocation(store, clientId)
				})
				require.Contains(t, logs.String(), "level=ERROR")
				require.Contains(t, logs.String(), `failures="`+missing+` (not configured)"`)
				counted := clientId == "" || missing != userConsents && missing != referenceTokens
				if attribute := attributes[missing]; attribute != "" && counted {
					require.Contains(t, logs.String(), attribute)
				}
			})
		}
	}
}

func TestSubjectGrantRevocationWithoutLogger(t *testing.T) {
	t.Parallel()
	stores := newSubjectGrantStores(t)
	service := stores.service(nil)
	failure := errors.New("codes down")
	stores.fail = map[string]error{authorizationCodes: failure}
	require.ErrorIs(t, service.RemoveAllGrantsAsync(context.Background(), "alice", "", ""), failure)
	stores.fail = nil
	require.NoError(t, service.RemoveAllGrantsAsync(context.Background(), "alice", "", ""))
}

// snapshotRefreshStore removes by subject only what was stored when the
// removal started, as a database statement working on a snapshot does, and
// runs during between the two.
type snapshotRefreshStore struct {
	*rotationStore
	during func(round int) error
	rounds []int
}

func (s *snapshotRefreshStore) removeVisible(match func(*models.RefreshToken) bool) (int, error) {
	ctx := context.Background()
	var visible []string
	for _, handle := range s.storedHandles() {
		if token, err := s.GetRefreshToken(ctx, handle); err == nil && match(token) {
			visible = append(visible, handle)
		}
	}
	if err := s.during(len(s.rounds) + 1); err != nil {
		return 0, err
	}
	removed := 0
	for _, handle := range visible {
		if _, err := s.GetRefreshToken(ctx, handle); err != nil {
			continue
		}
		if err := s.RemoveRefreshToken(ctx, handle); err != nil {
			return removed, err
		}
		removed++
	}
	s.rounds = append(s.rounds, removed)
	return removed, nil
}

func (s *snapshotRefreshStore) RemoveRefreshTokensBySubject(_ context.Context, subjectId string) (int, error) {
	return s.removeVisible(func(token *models.RefreshToken) bool { return token.SubjectId() == subjectId })
}

func (s *snapshotRefreshStore) RemoveRefreshTokensBySubjectAndClient(_ context.Context, subjectId, clientId string) (int, error) {
	return s.removeVisible(func(token *models.RefreshToken) bool {
		return token.SubjectId() == subjectId && token.ClientId == clientId
	})
}

// snapshotScene is a revocation over a snapshotRefreshStore that holds one
// refresh token of alice, and the service that redeems it.
type snapshotScene struct {
	stores  *subjectGrantStores
	refresh *snapshotRefreshStore
	tokens  *RefreshTokenService
	client  *models.Client
	// handle is the last refresh token the client was given.
	handle string
}

func newSnapshotScene(t *testing.T, consumption services.RefreshTokenConsumption) *snapshotScene {
	t.Helper()
	scene := &snapshotScene{
		stores:  newSubjectGrantStores(t),
		refresh: &snapshotRefreshStore{rotationStore: newRotationStore()},
		client:  consumptionClient("client-x", wicket.TokenUsageOneTimeOnly),
		handle:  "R",
	}
	scene.stores.refresh = scene.refresh
	scene.tokens = consumptionService(scene.refresh, consumption)
	issueRefreshToken(t, scene.refresh, "issued", scene.client)
	token := getRefreshToken(t, scene.refresh, "issued")
	token.Subject = userWithSubject("alice")
	require.NoError(t, scene.refresh.StoreRefreshToken(context.Background(), scene.handle, token))
	return scene
}

// renew redeems the refresh token of the client, which receives the next one.
func (s *snapshotScene) renew(t *testing.T) {
	s.handle = requireIssued(t, s.tokens, s.handle, s.client)
}

// A renewal that completes while a round removes the refresh tokens leaves
// nothing valid, even on a store that does not see what is written meanwhile.
// When a redeemed record is removed right away that round finds nothing: one
// empty round does not end the removal.
func TestSubjectGrantRevocationRemovesARefreshTokenRotatedMeanwhile(t *testing.T) {
	t.Parallel()
	for consumptionName, tc := range map[string]struct {
		consumption services.RefreshTokenConsumption
		rounds      []int
	}{
		"kept":    {services.RefreshTokenKeptOnRedemption, []int{1, 0, 0}},
		"marked":  {services.RefreshTokenMarkedOnRedemption, []int{1, 1, 0, 0}},
		"removed": {services.RefreshTokenRemovedOnRedemption, []int{0, 1, 0, 0}},
	} {
		for scopeName, clientId := range subjectScopes {
			t.Run(consumptionName+", "+scopeName, func(t *testing.T) {
				t.Parallel()
				scene := newSnapshotScene(t, tc.consumption)
				scene.refresh.during = func(round int) error {
					if round == 1 {
						scene.renew(t)
					}
					return nil
				}

				require.NoError(t, scene.stores.service(nil).RemoveAllGrantsAsync(context.Background(), "alice", clientId, ""))

				require.Equal(t, tc.rounds, scene.refresh.rounds)
				requireRefused(t, scene.tokens, scene.handle, scene.client)
				requireRefused(t, scene.tokens, "R", scene.client)
				require.Equal(t, removals(clientId, len(tc.rounds)), scene.stores.calls)
			})
		}
	}
}

func TestSubjectGrantRevocationReportsRefreshTokensThatDoNotSettle(t *testing.T) {
	t.Parallel()
	for name, clientId := range subjectScopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scene := newSnapshotScene(t, services.RefreshTokenMarkedOnRedemption)
			scene.refresh.during = func(int) error {
				scene.renew(t)
				return nil
			}
			logger, logs := storeErrRedactionTokensLogger()

			err := scene.stores.service(logger).RemoveAllGrantsAsync(context.Background(), "alice", clientId, "")

			require.EqualError(t, err, "refresh tokens: removal did not settle")
			require.Equal(t, []int{1, 1, 1, 1, 1, 1, 1, 1}, scene.refresh.rounds)
			require.Equal(t, removals(clientId, 8), scene.stores.calls)
			require.Contains(t, logs.String(), "level=ERROR")
			require.Contains(t, logs.String(), `failures="refresh tokens (did not settle)"`)
			require.Contains(t, logs.String(), "refreshTokens=8")
		})
	}
}

// scriptedRefreshStore reports the scripted counts and then failure.
type scriptedRefreshStore struct {
	storage.RefreshTokenStore
	counts  []int
	failure error
}

func (s *scriptedRefreshStore) next() (int, error) {
	if len(s.counts) == 0 {
		return 0, s.failure
	}
	count := s.counts[0]
	s.counts = s.counts[1:]
	return count, nil
}

func (s *scriptedRefreshStore) RemoveRefreshTokensBySubject(context.Context, string) (int, error) {
	return s.next()
}

func (s *scriptedRefreshStore) RemoveRefreshTokensBySubjectAndClient(context.Context, string, string) (int, error) {
	return s.next()
}

func TestSubjectGrantRevocationRoundsOfTheRefreshTokens(t *testing.T) {
	t.Parallel()
	failure := errors.New("connection lost")
	for name, tc := range map[string]struct {
		counts  []int
		failure error
		rounds  int
		sum     int
		want    string
	}{
		"nothing stored":                     {counts: []int{0, 0}, rounds: 2},
		"an empty round between two others":  {counts: []int{2, 0, 3, 0, 0}, rounds: 5, sum: 5},
		"settled by the last two rounds":     {counts: []int{1, 1, 1, 1, 1, 1, 0, 0}, rounds: 8, sum: 6},
		"empty only in the last round":       {counts: []int{1, 1, 1, 1, 1, 1, 1, 0}, rounds: 8, sum: 7, want: "refresh tokens: removal did not settle"},
		"every other round empty":            {counts: []int{0, 1, 0, 1, 0, 1, 0, 1}, rounds: 8, sum: 4, want: "refresh tokens: removal did not settle"},
		"a failure after the first round":    {counts: []int{4}, failure: failure, rounds: 2, sum: 4, want: "refresh tokens: *errors.errorString"},
		"a failure after one that was empty": {counts: []int{4, 0}, failure: failure, rounds: 3, sum: 4, want: "refresh tokens: *errors.errorString"},
	} {
		for scopeName, clientId := range subjectScopes {
			t.Run(name+", "+scopeName, func(t *testing.T) {
				t.Parallel()
				stores := newSubjectGrantStores(t)
				stores.refresh = &scriptedRefreshStore{counts: tc.counts, failure: tc.failure}
				logger, logs := storeErrRedactionTokensLogger()

				err := stores.service(logger).RemoveAllGrantsAsync(context.Background(), "alice", clientId, "")

				if tc.want == "" {
					require.NoError(t, err)
				} else {
					require.EqualError(t, err, tc.want)
				}
				if tc.failure != nil {
					require.ErrorIs(t, err, tc.failure)
				}
				require.Equal(t, removals(clientId, tc.rounds), stores.calls)
				require.Contains(t, logs.String(), fmt.Sprintf("refreshTokens=%d", tc.sum))
			})
		}
	}
}
