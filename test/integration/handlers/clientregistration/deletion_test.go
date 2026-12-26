// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// apiSecret is the secret the API resource introspects tokens with.
const apiSecret = "api-secret"

// Kinds of grant a client leaves in the stores.
const (
	codeGrants      = "authorization codes"
	refreshGrants   = "refresh tokens"
	referenceGrants = "reference tokens"
	consentGrants   = "user consents"
	persistedGrants = "persisted grants"
)

var grantKinds = []string{codeGrants, refreshGrants, referenceGrants, consentGrants, persistedGrants}

// grantStores are the stores a deletion host serves its grants from, held
// by the test so it can write and observe them directly.
type grantStores struct {
	codes     *storage_impl.AuthorizationCodeStore
	refresh   *storage_impl.RefreshTokenStore
	reference *storage_impl.ReferenceTokenStore
	consents  *storage_impl.UserConsentStore
	persisted *storage_memory.MemoryPersistedGrantStore
}

// revoker is a client grant revoker over the stores themselves, as a host
// retrying a failed cascade builds it.
func (s grantStores) revoker() *services_impl.ClientGrantRevoker {
	return services_impl.NewClientGrantRevoker(s.codes, s.refresh, s.reference, s.consents, s.persisted,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
}

var errStoreUnavailable = errors.New("store unavailable")

// The failing stores are the in-memory stores whose removal by client
// fails without removing anything.
type failingCodeStore struct {
	*storage_impl.AuthorizationCodeStore
}

func (failingCodeStore) RemoveAuthorizationCodesByClient(context.Context, string) (int, error) {
	return 0, errStoreUnavailable
}

type failingRefreshStore struct {
	*storage_impl.RefreshTokenStore
}

func (failingRefreshStore) RemoveRefreshTokensByClient(context.Context, string) (int, error) {
	return 0, errStoreUnavailable
}

type failingReferenceStore struct {
	*storage_impl.ReferenceTokenStore
}

func (failingReferenceStore) RemoveReferenceTokensByClient(context.Context, string) (int, error) {
	return 0, errStoreUnavailable
}

// removalLog records, in order, the kinds of grant the server removed by
// client and the persisted grant filters it removed with.
type removalLog struct {
	mu      sync.Mutex
	kinds   []string
	filters []storage.PersistedGrantFilter
}

func (l *removalLog) add(kind string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.kinds = append(l.kinds, kind)
}

func (l *removalLog) taken() ([]string, []storage.PersistedGrantFilter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.kinds...), append([]storage.PersistedGrantFilter(nil), l.filters...)
}

// The recording stores log every removal by client and pass it on.
type recordingCodeStore struct {
	storage.AuthorizationCodeStore
	log *removalLog
}

func (s recordingCodeStore) RemoveAuthorizationCodesByClient(ctx context.Context, clientId string) (int, error) {
	s.log.add(codeGrants)
	return s.AuthorizationCodeStore.RemoveAuthorizationCodesByClient(ctx, clientId)
}

type recordingRefreshStore struct {
	storage.RefreshTokenStore
	log *removalLog
}

func (s recordingRefreshStore) RemoveRefreshTokensByClient(ctx context.Context, clientId string) (int, error) {
	s.log.add(refreshGrants)
	return s.RefreshTokenStore.RemoveRefreshTokensByClient(ctx, clientId)
}

type recordingReferenceStore struct {
	storage.ReferenceTokenStore
	log *removalLog
}

func (s recordingReferenceStore) RemoveReferenceTokensByClient(ctx context.Context, clientId string) (int, error) {
	s.log.add(referenceGrants)
	return s.ReferenceTokenStore.RemoveReferenceTokensByClient(ctx, clientId)
}

type recordingConsentStore struct {
	storage.UserConsentStore
	log *removalLog
}

func (s recordingConsentStore) RemoveUserConsentsByClient(ctx context.Context, clientId string) (int, error) {
	s.log.add(consentGrants)
	return s.UserConsentStore.RemoveUserConsentsByClient(ctx, clientId)
}

type recordingPersistedStore struct {
	storage.PersistedGrantStore
	log *removalLog
}

func (s recordingPersistedStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	s.log.mu.Lock()
	s.log.kinds = append(s.log.kinds, persistedGrants)
	s.log.filters = append(s.log.filters, *filter)
	s.log.mu.Unlock()
	return s.PersistedGrantStore.RemoveAll(ctx, filter)
}

type deletionHost struct {
	*integration_common.ClientRegistrationHost
	// registrations is the registration store the endpoint uses.
	registrations *storage_memory.MemoryClientRegistrationStore
	stores        grantStores
	// removals logs the removals by client the server asked for.
	removals *removalLog
}

// newDeletionHost starts a host over grantStores the test holds. The store
// of the kind failing, when it is one, fails its removal by client.
func newDeletionHost(t *testing.T, failing string) *deletionHost {
	t.Helper()
	stores := grantStores{
		codes:     storage_impl.NewAuthorizationCodeStore(),
		refresh:   storage_impl.NewRefreshTokenStore(),
		reference: storage_impl.NewReferenceTokenStore(),
		consents:  storage_impl.NewUserConsentStore(),
		persisted: storage_memory.NewMemoryPersistedGrantStore(),
	}
	registrations := storage_memory.NewMemoryClientRegistrationStore()
	removals := &removalLog{}
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{
		ApiResourceSecret: apiSecret,
		Declare: func(cfg *di.ServerConfig) {
			cfg.SetClientRegistrationStore(registrations)
			var codes storage.AuthorizationCodeStore = stores.codes
			var refresh storage.RefreshTokenStore = stores.refresh
			var reference storage.ReferenceTokenStore = stores.reference
			switch failing {
			case codeGrants:
				codes = failingCodeStore{stores.codes}
			case refreshGrants:
				refresh = failingRefreshStore{stores.refresh}
			case referenceGrants:
				reference = failingReferenceStore{stores.reference}
			}
			cfg.SetAuthorizationCodeStore(recordingCodeStore{codes, removals})
			cfg.SetRefreshTokenStore(recordingRefreshStore{refresh, removals})
			cfg.SetReferenceTokenStore(recordingReferenceStore{reference, removals})
			cfg.SetHandleStorage(storage.HandleStorageHashed)
			cfg.SetUserConsentStore(recordingConsentStore{stores.consents, removals})
			cfg.SetPersistedGrantStore(recordingPersistedStore{stores.persisted, removals})
		},
	})
	return &deletionHost{ClientRegistrationHost: host, registrations: registrations, stores: stores, removals: removals}
}

// grantClient is a registered client with a grant of every kind.
type grantClient struct {
	clientId, secret, token string
	// accessToken is a reference access token issued to the client.
	accessToken string
}

func (c grantClient) handle(kind string) string { return kind + ":" + c.clientId }
func (c grantClient) subject() string           { return "subject:" + c.clientId }

// seed registers a confidential client, makes it receive reference access
// tokens, has one issued and writes a grant of every kind for it.
func (d *deletionHost) seed(t *testing.T) grantClient {
	t.Helper()
	ctx := context.Background()
	var c grantClient
	c.clientId, c.secret, c.token = registerSecretClient(t, d.ClientRegistrationHost, `{"grant_types":["client_credentials"],"scope":"api"}`)

	// Registration metadata cannot ask for reference tokens; the host can.
	registration, err := d.registrations.FindClientRegistration(ctx, c.clientId)
	require.NoError(t, err)
	registration.Client.AccessTokenType = wicket.AccessTokenTypeReference
	_, err = d.registrations.UpdateClientRegistration(ctx, registration, registration.Revision)
	require.NoError(t, err)

	r := tokenFor(t, d.ClientRegistrationHost, c.clientId, c.secret)
	require.Equal(t, http.StatusOK, r.status, r.raw)
	c.accessToken = r.text("access_token")
	require.NotEmpty(t, c.accessToken)
	require.NotContains(t, c.accessToken, ".", "the access token is a reference")

	now := time.Now()
	code := models.NewAuthorizationCode()
	code.ClientId, code.CreationTime, code.Lifetime = c.clientId, now, 300
	require.NoError(t, d.stores.codes.StoreAuthorizationCode(ctx, storage.HandleKey(storage.HandleKindAuthorizationCode, c.handle(codeGrants)), code))
	refresh := models.NewRefreshToken()
	refresh.ClientId, refresh.CreationTime, refresh.Lifetime = c.clientId, now, 3600
	require.NoError(t, d.stores.refresh.StoreRefreshToken(ctx, storage.HandleKey(storage.HandleKindRefreshToken, c.handle(refreshGrants)), refresh))
	reference := &models.Token{ClientId: c.clientId, CreationTime: now, Lifetime: 3600}
	require.NoError(t, d.stores.reference.StoreReferenceToken(ctx, storage.HandleKey(storage.HandleKindReferenceToken, c.handle(referenceGrants)), reference))
	require.NoError(t, d.stores.consents.StoreUserConsent(ctx, &models.Consent{
		SubjectId: c.subject(), ClientId: c.clientId, Scopes: []string{"api"}, CreationTime: now,
	}))
	require.NoError(t, d.stores.persisted.Store(ctx, &models.PersistedGrant{
		Key: c.handle(persistedGrants), Type: "custom", SubjectId: c.subject(), ClientId: c.clientId, CreationTime: now,
	}))
	return c
}

// holds reports whether the store of kind holds the grant of c that seed
// wrote; for reference tokens, also any other reference token of c.
func (d *deletionHost) holds(t *testing.T, kind string, c grantClient) bool {
	t.Helper()
	ctx := context.Background()
	var err error
	switch kind {
	case codeGrants:
		_, err = d.stores.codes.GetAuthorizationCode(ctx, storage.HandleKey(storage.HandleKindAuthorizationCode, c.handle(kind)))
	case refreshGrants:
		_, err = d.stores.refresh.GetRefreshToken(ctx, storage.HandleKey(storage.HandleKindRefreshToken, c.handle(kind)))
	case referenceGrants:
		_, err = d.stores.reference.GetReferenceToken(ctx, storage.HandleKey(storage.HandleKindReferenceToken, c.handle(kind)))
	case consentGrants:
		_, err = d.stores.consents.GetUserConsent(ctx, c.subject(), c.clientId)
	case persistedGrants:
		grants, err := d.stores.persisted.GetAll(ctx, &storage.PersistedGrantFilter{ClientId: c.clientId})
		require.NoError(t, err)
		return len(grants) > 0
	}
	if errors.Is(err, storage.ErrNotFound) {
		return false
	}
	require.NoError(t, err, kind)
	return true
}

func (d *deletionHost) requireHolds(t *testing.T, c grantClient, kinds ...string) {
	t.Helper()
	for _, kind := range kinds {
		require.True(t, d.holds(t, kind, c), "the %s of %s are kept", kind, c.clientId)
	}
}

func (d *deletionHost) requireHoldsNone(t *testing.T, c grantClient, kinds ...string) {
	t.Helper()
	for _, kind := range kinds {
		require.False(t, d.holds(t, kind, c), "the %s of %s are removed", kind, c.clientId)
	}
}

func without(kinds []string, left string) []string {
	var out []string
	for _, kind := range kinds {
		if kind != left {
			out = append(out, kind)
		}
	}
	return out
}

// active introspects token as the API and reports whether it is active.
func (d *deletionHost) active(t *testing.T, token string) bool {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, d.TestServer.URL+"/"+wicket.ProtocolRoutePathsIntrospection,
		strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	request.SetBasicAuth(integration_common.ClientRegistrationHostApiScope, apiSecret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r := send(t, d.ClientRegistrationHost, request)
	require.Equal(t, http.StatusOK, r.status, r.raw)
	active, ok := r.field("active").(bool)
	require.True(t, ok, r.raw)
	return active
}

// requireInvalidClient posts form to the token endpoint as c and expects
// the client authentication to fail.
func (d *deletionHost) requireInvalidClient(t *testing.T, c grantClient, form url.Values) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, d.TestServer.URL+"/"+wicket.ProtocolRoutePathsToken, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(c.clientId), url.QueryEscape(c.secret))
	r := send(t, d.ClientRegistrationHost, request)
	require.Equal(t, "invalid_client", r.text("error"), r.raw)
}

func (d *deletionHost) deleteClient(t *testing.T, c grantClient) reply {
	t.Helper()
	return send(t, d.ClientRegistrationHost, managementRequest(t, d.ClientRegistrationHost, http.MethodDelete, c.clientId, c.token, ""))
}

// requireRemovedInOrder fails unless the server removed the grants of c
// from every store once, in the cascade order, the persisted grants with a
// filter naming the client alone.
func (d *deletionHost) requireRemovedInOrder(t *testing.T, c grantClient) {
	t.Helper()
	kinds, filters := d.removals.taken()
	require.Equal(t, grantKinds, kinds)
	require.Equal(t, []storage.PersistedGrantFilter{{ClientId: c.clientId}}, filters)
}

func (d *deletionHost) requireRegistrationDeleted(t *testing.T, c grantClient) {
	t.Helper()
	_, err := d.registrations.FindClientRegistration(context.Background(), c.clientId)
	require.ErrorIs(t, err, storage.ErrNotFound)
	r := send(t, d.ClientRegistrationHost, managementRequest(t, d.ClientRegistrationHost, http.MethodGet, c.clientId, c.token, ""))
	require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
	require.Equal(t, `Bearer error="invalid_token"`, r.header.Get("WWW-Authenticate"))
}

// Deleting a client removes its registration and every grant it left in
// the stores; the grants of another client stay.
func TestDeletionRevokesTheGrantsOfTheClient(t *testing.T) {
	t.Parallel()
	d := newDeletionHost(t, "")
	a, b := d.seed(t), d.seed(t)
	d.requireHolds(t, a, grantKinds...)
	d.requireHolds(t, b, grantKinds...)
	require.True(t, d.active(t, a.accessToken))
	require.True(t, d.active(t, b.accessToken))

	r := d.deleteClient(t, a)
	require.Equal(t, http.StatusNoContent, r.status, r.raw)
	require.Empty(t, r.raw)
	require.Equal(t, "no-store", r.header.Get("Cache-Control"))
	require.Equal(t, "no-cache", r.header.Get("Pragma"))
	d.requireRemovedInOrder(t, a)

	d.requireRegistrationDeleted(t, a)
	d.requireHoldsNone(t, a, grantKinds...)
	n, err := d.stores.reference.RemoveReferenceTokensByClient(context.Background(), a.clientId)
	require.NoError(t, err)
	require.Zero(t, n, "the issued reference token of the deleted client is removed")
	require.False(t, d.active(t, a.accessToken))
	d.requireInvalidClient(t, a, url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}})

	d.requireHolds(t, b, grantKinds...)
	require.True(t, d.active(t, b.accessToken))
	_, err = d.registrations.FindClientRegistration(context.Background(), b.clientId)
	require.NoError(t, err)
}

// A failing store leaves its grants behind and fails the deletion; the
// registration is gone, the other stores are emptied of the client, the
// existence check refuses what is left and a retry of the revocation by the
// host removes it.
func TestDeletionWithAFailingStore(t *testing.T) {
	t.Parallel()
	for _, failing := range []string{codeGrants, refreshGrants, referenceGrants} {
		t.Run(failing, func(t *testing.T) {
			t.Parallel()
			d := newDeletionHost(t, failing)
			a, b := d.seed(t), d.seed(t)
			require.True(t, d.active(t, a.accessToken))

			r := d.deleteClient(t, a)
			require.Equal(t, http.StatusInternalServerError, r.status, r.raw)
			require.NotContains(t, r.raw, errStoreUnavailable.Error())
			d.requireRemovedInOrder(t, a)

			d.requireRegistrationDeleted(t, a)
			d.requireHolds(t, a, failing)
			d.requireHoldsNone(t, a, without(grantKinds, failing)...)
			d.requireHolds(t, b, grantKinds...)
			switch failing {
			case codeGrants:
				d.requireInvalidClient(t, a, url.Values{"grant_type": {"authorization_code"}, "code": {a.handle(codeGrants)}, "redirect_uri": {"https://app.example/cb"}})
			case refreshGrants:
				d.requireInvalidClient(t, a, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {a.handle(refreshGrants)}})
			case referenceGrants:
				require.False(t, d.active(t, a.accessToken), "the existence check refuses the token left behind")
			}

			r = d.deleteClient(t, a)
			require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
			require.Equal(t, `Bearer error="invalid_token"`, r.header.Get("WWW-Authenticate"))

			require.NoError(t, d.stores.revoker().Revoke(context.Background(), a.clientId))
			d.requireHoldsNone(t, a, grantKinds...)
			n, err := d.stores.reference.RemoveReferenceTokensByClient(context.Background(), a.clientId)
			require.NoError(t, err)
			require.Zero(t, n)
			d.requireHolds(t, b, grantKinds...)
			require.True(t, d.active(t, b.accessToken))
		})
	}
}

// A deleted client id stays taken, and its registration access token is
// refused.
func TestDeletedClientIdIsNotRegisteredAgain(t *testing.T) {
	t.Parallel()
	d := newDeletionHost(t, "")
	a := d.seed(t)
	registration, err := d.registrations.FindClientRegistration(context.Background(), a.clientId)
	require.NoError(t, err)

	r := d.deleteClient(t, a)
	require.Equal(t, http.StatusNoContent, r.status, r.raw)

	_, err = d.registrations.RegisterClient(context.Background(), registration)
	require.ErrorIs(t, err, storage.ErrDuplicateHandle)

	r = d.deleteClient(t, a)
	require.Equal(t, http.StatusUnauthorized, r.status, r.raw)
	require.Equal(t, `Bearer error="invalid_token"`, r.header.Get("WWW-Authenticate"))
}
