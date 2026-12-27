// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/recordcheck"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// The tests below keep the round trip cases complete when a model gains a
// field: they fail until the field has a value in the fixtures and a case that
// checks it.

// recordFixtures are the fixtures of one model.
type recordFixtures struct {
	fields   fieldCases // nil when the cases compare every field
	defaults []any      // the zero record, and what a constructor returns
	records  map[string]any
}

func allRecordFixtures() map[string]recordFixtures {
	pushed := newPushedAuthorizationRequest("client-a")
	registered, updated := newClientRegistration("client-a"), updatedClientRegistration("client-a", 1)
	registered.Revision, updated.Revision = 1, 1
	return map[string]recordFixtures{
		"authorization code": {authorizationCodeFields, []any{&models.AuthorizationCode{}, models.NewAuthorizationCode()},
			map[string]any{"stored": fullAuthorizationCode()}},
		"refresh token": {refreshTokenFields, []any{&models.RefreshToken{}, models.NewRefreshToken()},
			map[string]any{"stored": fullRefreshToken(), "updated": changedRefreshToken()}},
		"saved access token": {savedAccessTokenFields, []any{&models.Token{}},
			map[string]any{"stored": fullToken(), "updated": changedToken()}},
		"reference token": {referenceTokenFields, []any{&models.Token{}},
			map[string]any{"stored": fullToken()}},
		"device code": {deviceCodeFields, []any{&models.DeviceCode{}, models.NewDeviceCode()},
			map[string]any{"stored": fullDeviceCode(), "updated": changedDeviceCode()}},
		"CIBA request": {backchannelRequestFields, []any{&models.BackchannelAuthenticationRequest{}},
			map[string]any{"stored": fullBackchannelRequest(), "updated": changedBackchannelRequest()}},
		"consent": {consentFields, []any{&models.Consent{}},
			map[string]any{"stored": newConsent("subject-1", "client-a")}},
		"persisted grant": {persistedGrantFields, []any{&models.PersistedGrant{}},
			map[string]any{"stored": fullPersistedGrant(), "replaced": changedPersistedGrant()}},
		"pushed authorization request": {pushedAuthorizationRequestFields, []any{&models.PushedAuthorizationRequest{}},
			map[string]any{"stored": pushed}},
		"client registration": {nil, []any{&models.ClientRegistration{}},
			map[string]any{"registered": withoutClient(registered), "updated": withoutClient(updated)}},
		"registered client": {nil, []any{models.NewClient()}, map[string]any{"registered": registered.Client}},
		"updated client":    {nil, []any{&models.Client{}}, map[string]any{"updated": updated.Client}},
	}
}

// withoutClient leaves a client in the registration that has nothing unset:
// the client has entries of its own.
func withoutClient(registration *models.ClientRegistration) *models.ClientRegistration {
	copied := *registration
	copied.Client = updatedClientRegistration("client-a", 1).Client
	return &copied
}

func TestRecordsSetEveryField(t *testing.T) {
	t.Parallel()

	for model, fixtures := range allRecordFixtures() {
		for name, record := range fixtures.records {
			for _, defaults := range fixtures.defaults {
				for _, unset := range recordcheck.Unset(record, defaults) {
					// The saved access tokens have fields without a case, too.
					nested := strings.HasPrefix(unset, "AccessTokens[") && slices.ContainsFunc(savedAccessTokenFields.of(notRequired), func(field string) bool {
						return strings.HasSuffix(unset, "]."+field)
					})
					if cased, known := fixtures.fields[unset]; nested || known && cased == notRequired {
						continue
					}
					t.Errorf("the %s fixture of the %s does not set %s", name, model, unset)
				}
			}
		}
	}
}

func TestEveryFieldBelongsToACase(t *testing.T) {
	t.Parallel()

	for model, fixtures := range allRecordFixtures() {
		if fixtures.fields == nil {
			continue
		}
		fields := recordcheck.Fields(fixtures.defaults[0])
		for _, field := range fields {
			if _, known := fixtures.fields[field]; !known {
				t.Errorf("the field %s of the %s has no case: name the case that checks it in round_trip.go, or notRequired", field, model)
			}
		}
		for field := range fixtures.fields {
			if !slices.Contains(fields, field) {
				t.Errorf("round_trip.go names a case for %s, which is no field of the %s", field, model)
			}
		}
	}
}

// failsOn runs the case on store and returns what it reports.
func failsOn[S any](t testing.TB, c roundTripCase[S], store S) []string {
	return recordcheck.Failures(t, func(t testing.TB) { c.run(t, store) })
}

// expectLossesCaught runs the round trip cases of a family on stores that lose
// one field in one operation. The case of the field has to fail; when that is
// an optional one, no required case may. records returns what of a record has
// the field, and defaults the values a lost field reads back as.
func expectLossesCaught[S any](
	t *testing.T,
	cases []roundTripCase[S],
	fields fieldCases,
	operations []string,
	records func(record any) []any,
	defaults any,
	newStore func(flaw func(op string, record any)) S,
) {
	t.Helper()
	for _, field := range fields.required() {
		for _, operation := range operations {
			caught := fields[field]
			if caught == "ConsumedMarkRoundTrips" && operation == opStore {
				// The core marks a token through an update only.
				caught = remainingFields
			}
			flaw := func(op string, record any) {
				if op == operation {
					for _, record := range records(record) {
						recordcheck.Reset(record, field, defaults)
					}
				}
			}
			found := false
			for _, c := range cases {
				messages := failsOn(t, c, newStore(flaw))
				found = found || c.name == caught && len(messages) > 0
				if c.name == caught && len(messages) == 0 {
					t.Errorf("%s accepts a store that loses %s in %s", c.name, field, operation)
				}
				if caught == remainingFields && c.must && len(messages) > 0 {
					t.Errorf("the required case %s fails on a store that loses %s in %s: %s", c.name, field, operation, messages[0])
				}
			}
			if !found && !t.Failed() {
				t.Errorf("no case %s for %s", caught, field)
			}
		}
	}
}

func itself(record any) []any { return []any{record} }

func TestEveryFieldLossIsCaught(t *testing.T) {
	t.Parallel()

	t.Run("authorization code", func(t *testing.T) {
		expectLossesCaught(t, authorizationCodeRoundTrips, authorizationCodeFields, []string{opStore, opRead, opTake}, itself, &models.AuthorizationCode{},
			func(flaw func(string, any)) storage.AuthorizationCodeStore {
				store := newFakeAuthorizationCodeStore()
				store.medium.flaw = flaw
				return store
			})
	})
	newRefreshStore := func(flaw func(string, any)) storage.RefreshTokenStore {
		store := newFakeRefreshTokenStore()
		store.medium.flaw = flaw
		return store
	}
	t.Run("refresh token", func(t *testing.T) {
		expectLossesCaught(t, refreshTokenRoundTrips, refreshTokenFields, []string{opStore, opUpdate, opRead}, itself, &models.RefreshToken{}, newRefreshStore)
	})
	t.Run("saved access token", func(t *testing.T) {
		saved := func(record any) []any {
			var tokens []any
			for _, token := range record.(*models.RefreshToken).AccessTokens {
				tokens = append(tokens, token)
			}
			return tokens
		}
		expectLossesCaught(t, refreshTokenRoundTrips, savedAccessTokenFields, []string{opStore, opUpdate, opRead}, saved, &models.Token{}, newRefreshStore)
	})
	t.Run("reference token", func(t *testing.T) {
		expectLossesCaught(t, referenceTokenRoundTrips, referenceTokenFields, []string{opStore, opRead}, itself, &models.Token{},
			func(flaw func(string, any)) storage.ReferenceTokenStore {
				store := newFakeReferenceTokenStore()
				store.medium.flaw = flaw
				return store
			})
	})
	t.Run("device code", func(t *testing.T) {
		expectLossesCaught(t, deviceFlowRoundTrips, deviceCodeFields, []string{opStore, opUpdate, opRead, opTake}, itself, &models.DeviceCode{},
			func(flaw func(string, any)) storage.DeviceFlowStore {
				store := newFakeDeviceFlowStore()
				store.medium.flaw = flaw
				return store
			})
	})
	t.Run("CIBA request", func(t *testing.T) {
		expectLossesCaught(t, backchannelRoundTrips, backchannelRequestFields, []string{opStore, opUpdate, opRead}, itself, &models.BackchannelAuthenticationRequest{},
			func(flaw func(string, any)) storage.BackchannelAuthenticationRequestStore {
				store := newFakeBackchannelStore()
				store.medium.flaw = flaw
				return store
			})
	})
	t.Run("consent", func(t *testing.T) {
		expectLossesCaught(t, userConsentRoundTrips, consentFields, []string{opStore, opRead, opList}, itself, &models.Consent{},
			func(flaw func(string, any)) storage.UserConsentStore {
				store := newFakeUserConsentStore()
				store.medium.flaw = flaw
				return store
			})
	})
	t.Run("persisted grant", func(t *testing.T) {
		expectLossesCaught(t, persistedGrantRoundTrips, persistedGrantFields, []string{opStore, opRead, opList}, itself, &models.PersistedGrant{},
			func(flaw func(string, any)) storage.PersistedGrantStore {
				store := newFakePersistedGrantStore()
				store.medium.flaw = flaw
				return store
			})
	})
	t.Run("pushed authorization request", func(t *testing.T) {
		expectLossesCaught(t, pushedAuthorizationRequestRoundTrips, pushedAuthorizationRequestFields, []string{opStore, opRead}, itself, &models.PushedAuthorizationRequest{},
			func(flaw func(string, any)) storage.PushedAuthorizationRequestStore {
				store := newFakePushedAuthorizationRequestStore()
				store.medium.flaw = flaw
				return store
			})
	})
}

// expectIssuerLossCaught runs the required cases of a family on stores that
// lose the issuer of the claims claimsOf finds in a record, in one operation.
// A lost issuer reads back as none, or as the one claims.NewClaim gives a claim
// that is made again from its type and value. The named case has to fail.
func expectIssuerLossCaught[S any, R any](
	t *testing.T,
	cases []roundTripCase[S],
	name string,
	operations []string,
	claimsOf func(record *R) []*claims.Claim,
	newStore func(medium fakeMedium) S,
) {
	t.Helper()
	at := slices.IndexFunc(cases, func(c roundTripCase[S]) bool { return c.name == name })
	if at < 0 || !cases[at].must {
		t.Fatalf("%s is not a required case", name)
	}
	for _, operation := range operations {
		for _, lost := range []string{"", claims.DefaultIssuer} {
			messages := failsOn(t, cases[at], newStore(fakeMedium{flaw: func(op string, record any) {
				if op == operation {
					for _, claim := range claimsOf(record.(*R)) {
						claim.Issuer = lost
					}
				}
			}}))
			if len(messages) == 0 {
				t.Errorf("%s accepts a store that returns the issuer %q for every claim in %s", name, lost, operation)
			} else if !strings.Contains(messages[0], "issuer") {
				t.Errorf("%s does not name the issuer: %s", name, messages[0])
			}
		}
	}
}

func TestClaimIssuerLossIsCaught(t *testing.T) {
	t.Parallel()

	expectIssuerLossCaught(t, authorizationCodeRoundTrips, "ClaimIssuersRoundTrip", []string{opStore, opRead, opTake},
		func(code *models.AuthorizationCode) []*claims.Claim { return code.Subject.Claims() },
		func(medium fakeMedium) storage.AuthorizationCodeStore {
			store := newFakeAuthorizationCodeStore()
			store.medium = medium
			return store
		})
	expectIssuerLossCaught(t, deviceFlowRoundTrips, "ClaimIssuersRoundTrip", []string{opStore, opUpdate, opRead, opTake},
		func(code *models.DeviceCode) []*claims.Claim { return code.Subject.Claims() },
		func(medium fakeMedium) storage.DeviceFlowStore {
			store := newFakeDeviceFlowStore()
			store.medium = medium
			return store
		})
	expectIssuerLossCaught(t, backchannelRoundTrips, "ClaimIssuersRoundTrip", []string{opStore, opUpdate, opRead},
		func(request *models.BackchannelAuthenticationRequest) []*claims.Claim {
			return request.Subject.Claims()
		},
		func(medium fakeMedium) storage.BackchannelAuthenticationRequestStore {
			store := newFakeBackchannelStore()
			store.medium = medium
			return store
		})
	expectIssuerLossCaught(t, referenceTokenRoundTrips, "ClaimsRoundTrip", []string{opStore, opRead},
		func(token *models.Token) []*claims.Claim { return token.Claims },
		func(medium fakeMedium) storage.ReferenceTokenStore {
			store := newFakeReferenceTokenStore()
			store.medium = medium
			return store
		})
	newRefreshStore := func(medium fakeMedium) storage.RefreshTokenStore {
		store := newFakeRefreshTokenStore()
		store.medium = medium
		return store
	}
	expectIssuerLossCaught(t, refreshTokenRoundTrips, "GrantRoundTrips", []string{opStore, opUpdate, opRead},
		func(token *models.RefreshToken) []*claims.Claim { return token.Subject.Claims() }, newRefreshStore)
	for _, resource := range []string{"", savedResource} {
		expectIssuerLossCaught(t, refreshTokenRoundTrips, "AccessTokenClaimsRoundTrip", []string{opStore, opUpdate, opRead},
			func(token *models.RefreshToken) []*claims.Claim {
				if saved := token.AccessTokens[resource]; saved != nil {
					return saved.Claims
				}
				return nil
			}, newRefreshStore)
	}
}

// A client field that is lost may read back as zero or as the value
// models.NewClient gives it. Registering finds both on the insert, and one of
// the two cases finds both on a read.
func TestEveryClientFieldLossIsCaught(t *testing.T) {
	t.Parallel()

	fails := func(name string, flaw func(op string, registration *models.ClientRegistration)) bool {
		store := newFakeClientRegistrationStore()
		store.medium.flaw = func(op string, record any) { flaw(op, record.(*models.ClientRegistration)) }
		for _, c := range clientRegistrationRoundTrips {
			if c.name == name && len(failsOn(t, c, storage.ClientRegistrationStore(store))) > 0 {
				return true
			}
		}
		return false
	}
	const register, update = "RegisterRoundTrip", "UpdateWithExpectedRevision"
	reset := func(field, operation string, from *models.Client) func(string, *models.ClientRegistration) {
		return func(op string, registration *models.ClientRegistration) {
			switch {
			case op != operation:
			case field == "allowedGrantTypes":
				if err := registration.Client.SetAllowedGrantTypes([]string{}); err != nil {
					t.Error(err)
				}
			case field == "ClientId":
				// The fake finds its row by the client id, so only a read
				// can lose it.
				if op == opRead {
					registration.Client.ClientId = ""
				}
			default:
				recordcheck.Reset(registration.Client, field, from)
			}
		}
	}
	for _, field := range recordcheck.Fields(&models.Client{}) {
		for lost, from := range map[string]*models.Client{"zero": {}, "its default": models.NewClient()} {
			if field != "ClientId" && !fails(register, reset(field, opStore, from)) {
				t.Errorf("%s accepts a store that inserts %s as %s", register, field, lost)
			}
			if !fails(register, reset(field, opRead, from)) && !fails(update, reset(field, opRead, from)) {
				t.Errorf("a store that reads %s back as %s is accepted", field, lost)
			}
		}
		if field != "ClientId" && !fails(update, reset(field, opUpdate, &models.Client{})) {
			t.Errorf("%s accepts a store that loses %s", update, field)
		}
	}
	for _, field := range []string{"RegistrationAccessTokenDigest", "RegistrationTime"} {
		for operation, name := range map[string]string{opStore: register, opUpdate: update, opRead: register} {
			if !fails(name, func(op string, registration *models.ClientRegistration) {
				if op == operation {
					recordcheck.Reset(registration, field, &models.ClientRegistration{})
				}
			}) {
				t.Errorf("%s accepts a store that loses %s in %s", name, field, operation)
			}
		}
	}
}

// Correct adapters differ in what the records they return look like. None of
// these differences may fail a case.
func TestStoresLikeADatabasePass(t *testing.T) {
	t.Parallel()

	medium := fakeMedium{likeDatabase: true}
	t.Run("authorization code", func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
			store := newFakeAuthorizationCodeStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("refresh token", func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			store := newFakeRefreshTokenStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("reference token", func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			store := newFakeReferenceTokenStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("consent", func(t *testing.T) {
		RunUserConsentStoreSuite(t, func() storage.UserConsentStore {
			store := newFakeUserConsentStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("device code", func(t *testing.T) {
		RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore {
			store := newFakeDeviceFlowStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("CIBA request", func(t *testing.T) {
		RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore {
			store := newFakeBackchannelStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("persisted grant", func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore {
			store := newFakePersistedGrantStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("client registration", func(t *testing.T) {
		RunClientRegistrationStoreSuite(t, func() storage.ClientRegistrationStore {
			store := newFakeClientRegistrationStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
	t.Run("pushed authorization request", func(t *testing.T) {
		RunPushedAuthorizationRequestStoreSuite(t, func() storage.PushedAuthorizationRequestStore {
			store := newFakePushedAuthorizationRequestStore()
			store.medium = medium
			return store
		}, WithMay(true))
	})
}

// slowRefreshTokenStore takes a few milliseconds for a call, as a database
// does. The calls do not wait for one another.
type slowRefreshTokenStore struct{ *fakeRefreshTokenStore }

const slowCall = 3 * time.Millisecond

func (s slowRefreshTokenStore) StoreRefreshToken(ctx context.Context, handle string, token *models.RefreshToken) error {
	time.Sleep(slowCall)
	return s.fakeRefreshTokenStore.StoreRefreshToken(ctx, handle, token)
}

func (s slowRefreshTokenStore) GetRefreshToken(ctx context.Context, handle string) (*models.RefreshToken, error) {
	time.Sleep(slowCall)
	return s.fakeRefreshTokenStore.GetRefreshToken(ctx, handle)
}

func (s slowRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	time.Sleep(slowCall)
	return s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
}

func TestSlowRefreshTokenStorePasses(t *testing.T) {
	t.Parallel()

	RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
		return slowRefreshTokenStore{newFakeRefreshTokenStore()}
	}, WithMay(true))
}

func TestUpdateRoundsAreBounded(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		done    int
		elapsed time.Duration
		want    bool
	}{
		{0, 0, true},
		{updateRoundsMin - 1, time.Hour, true},
		{updateRoundsMin, updateRoundsTime - 1, true},
		{updateRoundsMin, updateRoundsTime, false},
		{updateRoundsMax - 1, 0, true},
		{updateRoundsMax, 0, false},
	} {
		if got := moreUpdateRounds(test.done, test.elapsed); got != test.want {
			t.Errorf("moreUpdateRounds(%d, %v) = %v, want %v", test.done, test.elapsed, got, test.want)
		}
	}
	if updateRoundsMin != 200 || updateRoundsMax != 5000 || updateRoundsTime != time.Second {
		t.Errorf("rounds = %d to %d within %v, want 200 to 5000 within 1s", updateRoundsMin, updateRoundsMax, updateRoundsTime)
	}
}
