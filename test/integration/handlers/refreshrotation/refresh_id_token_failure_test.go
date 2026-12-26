// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package refreshrotation

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/tokens"
)

const (
	// openIdOneTimeClient redeems each refresh token once and may ask for
	// openid; its access tokens are reference tokens, so that nothing but
	// the identity token is signed when it redeems a refresh token.
	openIdOneTimeClient = "rotation.openid.onetime"
	// openIdReuseClient reuses its refresh tokens.
	openIdReuseClient = "rotation.openid.reuse"
	// openIdSlidingClient reuses refresh tokens that expire 4 minutes after
	// their last redemption.
	openIdSlidingClient = "rotation.openid.sliding"
)

func openIdClients() []*storage_models.Client {
	oneTime := client(openIdOneTimeClient, wicket.TokenUsageOneTimeOnly)
	reuse := client(openIdReuseClient, wicket.TokenUsageReUse)
	sliding := client(openIdSlidingClient, wicket.TokenUsageReUse)
	sliding.RefreshTokenExpiration = wicket.TokenExpirationSliding
	sliding.SlidingRefreshTokenLifetime = 240
	sliding.AbsoluteRefreshTokenLifetime = 600
	clients := []*storage_models.Client{oneTime, reuse, sliding}
	for _, c := range clients {
		c.AllowedScopes = []string{wicket.StandardScopesOpenId, "api1"}
		c.AccessTokenType = wicket.AccessTokenTypeReference
	}
	return clients
}

// failingSigningStore wraps a signing credential store and, while failing is
// set, answers as a store whose signing key is unavailable.
type failingSigningStore struct {
	storage.SigningCredentialStore
	failing atomic.Bool
}

var errSigningUnavailable = errors.New("signing credentials unavailable")

func (s *failingSigningStore) GetSigningCredentials(ctx context.Context) (*tokens.SigningCredentials, error) {
	if s.failing.Load() {
		return nil, errSigningUnavailable
	}
	return s.SigningCredentialStore.GetSigningCredentials(ctx)
}

// countingStore counts the records stored into it.
type countingStore struct {
	*storage_impl.RefreshTokenStore
	stored atomic.Int64
}

func (s *countingStore) StoreRefreshToken(ctx context.Context, handle string, token *storage_models.RefreshToken) error {
	err := s.RefreshTokenStore.StoreRefreshToken(ctx, handle, token)
	if err == nil {
		s.stored.Add(1)
	}
	return err
}

type idTokenFixture struct {
	*fixture
	counting *countingStore
	signing  []*failingSigningStore
}

// newIdTokenFixture starts the fixture with the openid clients and the
// openid identity resource, its signing stores wrapped so that a test can
// make signing fail.
func newIdTokenFixture(t *testing.T, consumption *services.RefreshTokenConsumption) *idTokenFixture {
	t.Helper()
	counting := &countingStore{RefreshTokenStore: storage_impl.NewRefreshTokenStore()}
	f := &idTokenFixture{fixture: newFixture(t, counting, consumption, openIdClients()...), counting: counting}
	// The pipeline hands the container its signing stores and identity
	// resources through providers read on every request.
	f.IdentityScopes = append(f.IdentityScopes, storage_models.IdentityResourcesOpenId())
	for i, store := range f.SigningCredentialStores {
		wrapped := &failingSigningStore{SigningCredentialStore: store}
		f.SigningCredentialStores[i] = wrapped
		f.signing = append(f.signing, wrapped)
	}
	return f
}

func (f *idTokenFixture) failSigning(failing bool) {
	for _, store := range f.signing {
		store.failing.Store(failing)
	}
}

// issueWith runs a password grant for bob with scope and returns the refresh
// token.
func (f *idTokenFixture) issueWith(t *testing.T, clientId string, scope string) string {
	t.Helper()
	status, body := f.post(t, url.Values{
		"grant_type":    {"password"},
		"client_id":     {clientId},
		"client_secret": {secret},
		"scope":         {scope},
		"username":      {"bob"},
		"password":      {"bob"},
	})
	require.Equal(t, http.StatusOK, status, "token endpoint: %s", body)
	refresh := gjson.Get(body, "refresh_token").String()
	require.NotEmpty(t, refresh)
	return refresh
}

func (f *idTokenFixture) record(t *testing.T, handle string) *storage_models.RefreshToken {
	t.Helper()
	token, err := f.store.GetRefreshToken(context.Background(), storage.HandleKey(storage.HandleKindRefreshToken, handle))
	require.NoError(t, err)
	return token
}

// failRedemption redeems refresh while signing fails and asserts that the
// redemption is answered with a server error and leaves the store exactly
// as it was: the record under refresh is unchanged and no successor was
// stored.
func (f *idTokenFixture) failRedemption(t *testing.T, clientId string, refresh string) {
	t.Helper()
	before := f.record(t, refresh)
	countBefore := f.count(t)

	f.failSigning(true)
	status, body := f.exchange(t, clientId, refresh)
	f.failSigning(false)
	// A handler error that is not a protocol error reaches the hosting
	// middleware, which answers it with a fixed 500 that carries no detail
	// of the failure (hosting/middleware.go).
	require.Equal(t, http.StatusInternalServerError, status, "refresh exchange: %s", body)
	require.Equal(t, "Internal Server Error\n", body)
	require.NotContains(t, body, errSigningUnavailable.Error())
	for _, field := range []string{"access_token", "refresh_token", "id_token"} {
		require.Empty(t, gjson.Get(body, field).String(), "the failed redemption answered %s: %s", field, body)
	}

	after := f.record(t, refresh)
	require.Equal(t, before, after, "a failed identity token changed the redeemed record")
	require.Nil(t, after.ConsumedTime)
	require.Empty(t, after.RotatedTo)
	require.Equal(t, countBefore, f.count(t), "a failed identity token stored a successor")
}

// count returns how many records have been stored so far.
func (f *idTokenFixture) count(t *testing.T) int64 {
	t.Helper()
	return f.counting.stored.Load()
}

func (f *idTokenFixture) requireIdToken(t *testing.T, body string) {
	t.Helper()
	require.NotEmpty(t, gjson.Get(body, "id_token").String(), "no identity token: %s", body)
}

// Matrix rows 1 and 2: under both rotating declarations a redemption whose
// identity token fails consumes nothing, and the old handle is redeemed on
// retry.
func TestIdTokenFailureLeavesRotatingHandleRedeemable(t *testing.T) {
	for name, consumption := range map[string]services.RefreshTokenConsumption{
		"removed": services.RefreshTokenRemovedOnRedemption,
		"marked":  services.RefreshTokenMarkedOnRedemption,
	} {
		t.Run(name, func(t *testing.T) {
			f := newIdTokenFixture(t, &consumption)
			refresh := f.issueWith(t, openIdOneTimeClient, "openid api1 offline_access")

			f.failRedemption(t, openIdOneTimeClient, refresh)

			status, body := f.exchange(t, openIdOneTimeClient, refresh)
			require.Equal(t, http.StatusOK, status, "retry: %s", body)
			f.requireIdToken(t, body)
			rotated := gjson.Get(body, "refresh_token").String()
			require.NotEmpty(t, rotated)
			require.NotEqual(t, refresh, rotated)

			// The retry was an ordinary first redemption: the successor is
			// valid, and only now is the old handle consumed.
			require.NotEqual(t, rotated, f.redeem(t, openIdOneTimeClient, rotated))
			f.requireRefused(t, openIdOneTimeClient, refresh)
		})
	}
}

// Matrix row 3: without rotation a redemption whose identity token fails
// writes nothing back, neither the access token nor a sliding renewal nor
// the backfill of a legacy record, and the retry keeps the handle.
func TestIdTokenFailureLeavesKeptHandleUnchanged(t *testing.T) {
	cases := map[string]struct {
		consumption *services.RefreshTokenConsumption
		clientId    string
		legacy      bool
	}{
		"kept one-time":   {consumption: new(services.RefreshTokenKeptOnRedemption), clientId: openIdOneTimeClient},
		"undeclared":      {clientId: openIdOneTimeClient},
		"marked reuse":    {consumption: new(services.RefreshTokenMarkedOnRedemption), clientId: openIdReuseClient},
		"sliding reuse":   {clientId: openIdSlidingClient},
		"legacy one-time": {consumption: new(services.RefreshTokenKeptOnRedemption), clientId: openIdOneTimeClient, legacy: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newIdTokenFixture(t, tc.consumption)
			refresh := f.issueWith(t, tc.clientId, "openid api1 offline_access")
			if tc.legacy {
				f.makeLegacy(t, refresh)
			}

			f.failRedemption(t, tc.clientId, refresh)
			if tc.legacy {
				require.True(t, f.record(t, refresh).CreationTime.IsZero(), "the backfill was written back")
			}

			status, body := f.exchange(t, tc.clientId, refresh)
			require.Equal(t, http.StatusOK, status, "retry: %s", body)
			f.requireIdToken(t, body)
			require.Equal(t, refresh, gjson.Get(body, "refresh_token").String())
			if tc.legacy {
				require.False(t, f.record(t, refresh).CreationTime.IsZero(), "the retry did not write the backfill back")
			}
		})
	}
}

// Matrix row 4: without openid no identity token is issued, so failing
// signing keys do not affect the redemption.
func TestRedemptionWithoutOpenIdIgnoresSigning(t *testing.T) {
	f := newIdTokenFixture(t, new(services.RefreshTokenMarkedOnRedemption))
	refresh := f.issueWith(t, openIdOneTimeClient, "api1 offline_access")

	f.failSigning(true)
	status, body := f.exchange(t, openIdOneTimeClient, refresh)
	f.failSigning(false)
	require.Equal(t, http.StatusOK, status, "refresh exchange: %s", body)
	require.Empty(t, gjson.Get(body, "id_token").String())
	require.NotEqual(t, refresh, gjson.Get(body, "refresh_token").String())
	require.NotNil(t, f.record(t, refresh).ConsumedTime)
}

// Matrix row 5: of simultaneous redemptions of one handle with openid
// exactly one is answered, with an identity token and a new handle; the
// identity tokens signed for the others are discarded with their answers.
func TestConcurrentRedemptionWithIdToken(t *testing.T) {
	const requests = 12
	for name, consumption := range map[string]services.RefreshTokenConsumption{
		"removed": services.RefreshTokenRemovedOnRedemption,
		"marked":  services.RefreshTokenMarkedOnRedemption,
	} {
		t.Run(name, func(t *testing.T) {
			f := newIdTokenFixture(t, &consumption)
			refresh := f.issueWith(t, openIdOneTimeClient, "openid api1 offline_access")

			type answer struct {
				status int
				body   string
			}
			answers := make([]answer, requests)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range requests {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					status, body := f.exchangeQuietly(refresh)
					answers[i] = answer{status: status, body: body}
				}()
			}
			close(start)
			wg.Wait()

			issued := 0
			var rotated string
			for _, a := range answers {
				switch a.status {
				case http.StatusOK:
					issued++
					f.requireIdToken(t, a.body)
					next := gjson.Get(a.body, "refresh_token").String()
					require.NotEmpty(t, next)
					require.NotEqual(t, refresh, next)
					rotated = next
				case http.StatusBadRequest:
					require.Equal(t, "invalid_grant", gjson.Get(a.body, "error").String(), a.body)
				default:
					t.Fatalf("unexpected answer %d: %s", a.status, a.body)
				}
			}
			require.Equal(t, 1, issued, "exactly one redemption succeeds")
			// The winner's successor was stored and is redeemable. Under
			// marking it is not redeemed: a loser arriving after the commit
			// finds the record consumed and, as a replay, may already have
			// revoked the successor down the link.
			if consumption == services.RefreshTokenRemovedOnRedemption {
				f.redeem(t, openIdOneTimeClient, rotated)
			}
		})
	}
}

// exchangeQuietly redeems refresh for openIdOneTimeClient from a goroutine
// other than the test's, reporting a transport failure in the body.
func (f *idTokenFixture) exchangeQuietly(refresh string) (int, string) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {openIdOneTimeClient},
		"client_secret": {secret},
		"refresh_token": {refresh},
	}
	response, err := f.BackChannelClient.PostForm(f.TestServer.URL+integration_common.TokenEndpoint, form)
	if err != nil {
		return 0, err.Error()
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	return response.StatusCode, string(body)
}
