// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"maps"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/recordcheck"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// roundTripCase is a case that checks what a store returns of a record it was
// given. It gets a fresh empty store. Unlike the other cases it takes a
// testing.TB, so that the tests of this package can run it on a store that
// loses a field and look at the verdict.
type roundTripCase[S any] struct {
	name string
	must bool
	run  func(t testing.TB, store S)
}

func runRoundTrips[S any](t *testing.T, cfg options, newStore func() S, cases []roundTripCase[S]) {
	t.Helper()
	for _, c := range cases {
		run := func(t *testing.T) {
			t.Parallel()
			c.run(t, newStore())
		}
		if c.must {
			mustCase(t, c.name, run)
		} else {
			cfg.mayCase(t, c.name, run)
		}
	}
}

// fieldCases names, for every field of a model, the round trip case that
// checks it. A field a store does not have to keep is listed as notRequired.
// The tests of this package fail when a field of the model is missing here.
type fieldCases map[string]string

// notRequired marks a field without a case: the version, which the store
// assigns, and fields the core neither reads nor writes.
const notRequired = ""

const remainingFields = "RemainingFieldsRoundTrip"

// of returns the fields the named case checks, sorted.
func (f fieldCases) of(name string) []string {
	var fields []string
	for _, field := range slices.Sorted(maps.Keys(f)) {
		if f[field] == name {
			fields = append(fields, field)
		}
	}
	if len(fields) == 0 {
		panic("storagetest: no field belongs to the case " + name)
	}
	return fields
}

// required returns the fields a case checks, sorted.
func (f fieldCases) required() []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(f)), func(field string) bool { return f[field] == notRequired })
}

var authorizationCodeFields = fieldCases{
	"CodeChallenge":         "AuthorizationRestrictionsRoundTrip",
	"CodeChallengeMethod":   "AuthorizationRestrictionsRoundTrip",
	"RequestedResourceGaps": "AuthorizationRestrictionsRoundTrip",
	"SessionId":             "AuthorizationRestrictionsRoundTrip",
	"DPoPKeyThumbprint":     "ProofBindingRoundTrips",
	"CreationTime":          remainingFields,
	"Lifetime":              remainingFields,
	"ClientId":              remainingFields,
	"Subject":               remainingFields,
	"IsOpenId":              remainingFields,
	"RequestedScopes":       remainingFields,
	"RedirectUri":           remainingFields,
	"Nonce":                 remainingFields,
	"StateHash":             remainingFields,
	"WasConsentShown":       remainingFields,
	"Description":           remainingFields,
	"Properties":            remainingFields,
}

var refreshTokenFields = fieldCases{
	"Subject":                "GrantRoundTrips",
	"SessionId":              "GrantRoundTrips",
	"ClientId":               "GrantRoundTrips",
	"AuthorizedScopes":       "GrantRoundTrips",
	"AuthorizedResourceGaps": "GrantRoundTrips",
	"CreationTime":           "LifetimeUpdateRoundTrips",
	"Lifetime":               "LifetimeUpdateRoundTrips",
	"ConsumedTime":           "ConsumedMarkRoundTrips",
	"RotatedTo":              "ConsumedMarkRoundTrips",
	"AccessTokens":           "AccessTokenAndProofBindingRoundTrip",
	"DPoPKeyThumbprint":      "AccessTokenAndProofBindingRoundTrip",
	"Description":            remainingFields,
	"AccessToken":            notRequired,
	"Version":                notRequired,
}

// savedAccessTokenFields are the fields of the access tokens a refresh token
// carries.
var savedAccessTokenFields = fieldCases{
	"ClientId":                 "AccessTokenAndProofBindingRoundTrip",
	"AccessTokenType":          "AccessTokenAndProofBindingRoundTrip",
	"IncludeJwtId":             "AccessTokenAndProofBindingRoundTrip",
	"Audiences":                "AccessTokenAudiencesRoundTrip",
	"Claims":                   "AccessTokenClaimsRoundTrip",
	"Type":                     "AccessTokenClaimsRoundTrip",
	"Confirmation":             "AccessTokenClaimsRoundTrip",
	"AllowedSigningAlgorithms": remainingFields,
	"Issuer":                   remainingFields,
	"CreationTime":             remainingFields,
	"Lifetime":                 remainingFields,
	"Description":              remainingFields,
	"Token":                    notRequired,
	"Version":                  notRequired,
}

var referenceTokenFields = fieldCases{
	"Claims":                   "ClaimsRoundTrip",
	"Audiences":                "AudiencesRoundTrip",
	"AllowedSigningAlgorithms": remainingFields,
	"Confirmation":             remainingFields,
	"Issuer":                   remainingFields,
	"CreationTime":             remainingFields,
	"Lifetime":                 remainingFields,
	"Type":                     remainingFields,
	"ClientId":                 remainingFields,
	"AccessTokenType":          remainingFields,
	"Description":              remainingFields,
	"IncludeJwtId":             remainingFields,
	"Token":                    notRequired,
	"Version":                  notRequired,
}

var deviceCodeFields = fieldCases{
	"CreationTime":     remainingFields,
	"Lifetime":         remainingFields,
	"ClientId":         remainingFields,
	"Description":      remainingFields,
	"IsOpenId":         remainingFields,
	"IsAuthorized":     remainingFields,
	"RequestedScopes":  remainingFields,
	"AuthorizedScopes": remainingFields,
	"Subject":          remainingFields,
	"SessionId":        remainingFields,
	"Version":          notRequired,
}

var backchannelRequestFields = fieldCases{
	"ExpirationTime":             "ExpirationAndResourcesRoundTrip",
	"RequestedResourceGaps":      "ExpirationAndResourcesRoundTrip",
	"RequestId":                  remainingFields,
	"ClientId":                   remainingFields,
	"SubjectId":                  remainingFields,
	"Subject":                    remainingFields,
	"RequestedScopes":            remainingFields,
	"DeliveryMode":               remainingFields,
	"BindingMessage":             remainingFields,
	"RequestedExpiry":            remainingFields,
	"Status":                     remainingFields,
	"CreationTime":               remainingFields,
	"PollInterval":               remainingFields,
	"LastPollTime":               remainingFields,
	"ClientNotificationToken":    remainingFields,
	"ClientNotificationEndpoint": remainingFields,
	"UserCode":                   notRequired,
	"RequestObject":              notRequired,
	"Version":                    notRequired,
}

var consentFields = fieldCases{
	"Expiration":   "ExpirationRoundTrips",
	"SubjectId":    "ScopesAndTimesRoundTrip",
	"ClientId":     "ScopesAndTimesRoundTrip",
	"Scopes":       "ScopesAndTimesRoundTrip",
	"CreationTime": "ScopesAndTimesRoundTrip",
}

var persistedGrantFields = fieldCases{
	"Key":          remainingFields,
	"Type":         remainingFields,
	"SubjectId":    remainingFields,
	"SessionId":    remainingFields,
	"ClientId":     remainingFields,
	"Description":  remainingFields,
	"CreationTime": remainingFields,
	"Expiration":   remainingFields,
	"ConsumedTime": remainingFields,
	"Data":         remainingFields,
}

var pushedAuthorizationRequestFields = fieldCases{
	"ClientId":            "WriteRoundTrip",
	"CreationTime":        "WriteRoundTrip",
	"EntryExpiration":     "WriteRoundTrip",
	"RetentionExpiration": "WriteRoundTrip",
	"Payload":             "WriteRoundTrip",
}

var authorizationCodeRoundTrips = []roundTripCase[storage.AuthorizationCodeStore]{
	{"AuthorizationRestrictionsRoundTrip", true, authorizationCodeRoundTrip("AuthorizationRestrictionsRoundTrip")},
	{"ProofBindingRoundTrips", true, checkCodeProofBinding},
	{"ClaimIssuersRoundTrip", true, checkCodeClaimIssuers},
	{"ReturnedCopyIsolated", false, checkCodeCopies},
	{remainingFields, false, authorizationCodeRoundTrip(remainingFields)},
}

var refreshTokenRoundTrips = []roundTripCase[storage.RefreshTokenStore]{
	{"GrantRoundTrips", true, checkRefreshGrant},
	{"ConsumedMarkRoundTrips", true, checkConsumedMark},
	{"LifetimeUpdateRoundTrips", true, checkLifetimeUpdate},
	{"AccessTokenAndProofBindingRoundTrip", true, checkAccessTokensAndProofBinding},
	{"EmptyResourceRestrictionRoundTrips", true, checkEmptyResourceRestriction},
	{"AccessTokenAudiencesRoundTrip", true, checkAccessTokenAudiences},
	{"AccessTokenClaimsRoundTrip", true, checkAccessTokenClaims},
	{"ReturnedCopyIsolated", false, checkRefreshCopies},
	{"LargeIntegerClaimsRoundTrip", false, checkRefreshLargeIntegers},
	{remainingFields, false, checkRefreshRemainingFields},
}

var referenceTokenRoundTrips = []roundTripCase[storage.ReferenceTokenStore]{
	{"ClaimsRoundTrip", true, referenceTokenRoundTrip("ClaimsRoundTrip")},
	{"AudiencesRoundTrip", true, checkReferenceAudiences},
	{"ReturnedCopyIsolated", false, checkReferenceCopies},
	{"LargeIntegerClaimsRoundTrip", false, checkReferenceLargeIntegers},
	{remainingFields, false, referenceTokenRoundTrip(remainingFields)},
}

var deviceFlowRoundTrips = []roundTripCase[storage.DeviceFlowStore]{
	{"ClaimIssuersRoundTrip", true, checkDeviceCodeClaimIssuers},
	{remainingFields, false, checkDeviceCodeFields},
}

var backchannelRoundTrips = []roundTripCase[storage.BackchannelAuthenticationRequestStore]{
	{"ExpirationAndResourcesRoundTrip", true, backchannelRoundTrip("ExpirationAndResourcesRoundTrip")},
	{"ClaimIssuersRoundTrip", true, checkBackchannelClaimIssuers},
	{remainingFields, false, backchannelRoundTrip(remainingFields)},
}

var userConsentRoundTrips = []roundTripCase[storage.UserConsentStore]{
	{"ExpirationRoundTrips", true, checkConsentExpiration},
	{"ScopesAndTimesRoundTrip", false, checkConsentScopesAndTimes},
}

var persistedGrantRoundTrips = []roundTripCase[storage.PersistedGrantStore]{
	{remainingFields, false, checkPersistedGrantFields},
}

var clientRegistrationRoundTrips = []roundTripCase[storage.ClientRegistrationStore]{
	{"RegisterRoundTrip", true, checkClientRegister},
	{"UpdateWithExpectedRevision", true, checkClientUpdate},
}

var pushedAuthorizationRequestRoundTrips = []roundTripCase[storage.PushedAuthorizationRequestStore]{
	{"WriteRoundTrip", true, checkPushedAuthorizationRequestWrite},
}

// expectFields checks the named fields of a record read back from the store.
func expectFields(t testing.TB, when string, want, got any, fields []string) {
	t.Helper()
	for _, difference := range recordcheck.Differences(want, got, fields...) {
		t.Errorf("%s: %s", when, difference)
	}
}

func expectNoError(t testing.TB, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// expectRecord ends the case when the store returned nil for a record it holds.
func expectRecord[T any](t testing.TB, record *T) {
	t.Helper()
	recordcheck.RequireRecord(t, record)
}

func newClaim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

// upstreamIssuer issued one claim of every fixture. The other claims have the
// issuer claims.NewClaim gives them, which a store must not give to all.
const upstreamIssuer = "https://login.example"

func newUpstreamClaim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value),
		claims.WithClaimIssuer(upstreamIssuer), claims.WithClaimOriginalIssuer(upstreamIssuer))
}

func principalOf(list ...*claims.Claim) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims(list),
	)))
}

// The full fixtures below set every field a store has to keep to a value other
// than its zero value. Times are whole seconds, so any medium can hold them.
// The changed fixtures are what an update writes: other values, except for the
// subject, session and client, which no update of the core changes.

func fullPrincipal() *claims.ClaimsPrincipal {
	return principalOf(
		newClaim(wicket.JwtClaimTypesSubject, "subject-1"),
		newClaim(wicket.JwtClaimTypesAuthenticationTime, fixedNow.Unix()),
		newClaim("role", "reader"),
		newUpstreamClaim("role", "writer"),
	)
}

func fullAuthorizationCode() *models.AuthorizationCode {
	code := models.NewAuthorizationCode()
	code.CreationTime = fixedNow.Add(-30 * time.Second)
	code.Lifetime = 120
	code.ClientId = "client-a"
	code.Subject = fullPrincipal()
	code.IsOpenId = true
	code.RequestedScopes = []string{"openid", "orders.read"}
	code.RequestedResourceGaps = []string{"https://api.example/orders", "https://api.example/Orders"}
	code.RedirectUri = "https://client.example/callback"
	code.Nonce = "nonce-1"
	code.StateHash = "state-hash-1"
	code.WasConsentShown = true
	code.SessionId = "session-1"
	code.CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	code.CodeChallengeMethod = "S256"
	code.Description = "tablet"
	code.Properties = map[string]string{"tier": "basic", "region": "eu"}
	code.DPoPKeyThumbprint = "code-key-thumbprint"
	return code
}

// tokenClaims are the claims of an access token bound to a key.
func tokenClaims(thumbprint string, scopes ...string) []*claims.Claim {
	list := []*claims.Claim{
		newClaim(wicket.JwtClaimTypesSubject, "subject-1"),
		newClaim(wicket.JwtClaimTypesSessionId, "session-1"),
		newClaim(wicket.JwtClaimTypesClientId, "client-a"),
		newClaim(wicket.JwtClaimTypesAuthenticationTime, fixedNow.Unix()),
		newClaim(wicket.JwtClaimTypesConfirmation, map[string]any{"jkt": thumbprint}),
	}
	for _, scope := range scopes {
		list = append(list, newClaim(wicket.JwtClaimTypesScope, scope))
	}
	return append(list, newUpstreamClaim("department", "sales"))
}

func fullToken() *models.Token {
	return &models.Token{
		AllowedSigningAlgorithms: []string{"PS256", "ES256"},
		Confirmation:             `{"jkt":"key-1"}`,
		Audiences:                []string{"https://api.example/orders", "urn:example:billing"},
		Issuer:                   "https://issuer.example",
		CreationTime:             fixedNow.Add(-time.Minute),
		Lifetime:                 900,
		Type:                     wicket.TokenTypesAccessToken,
		ClientId:                 "client-a",
		AccessTokenType:          wicket.AccessTokenTypeReference,
		Description:              "tablet",
		IncludeJwtId:             true,
		Claims:                   tokenClaims("key-1", "openid", "orders.read"),
	}
}

func changedToken() *models.Token {
	token := fullToken()
	token.AllowedSigningAlgorithms = []string{"ES384"}
	token.Confirmation = `{"jkt":"key-2"}`
	token.Audiences = []string{"https://api.example/stock"}
	token.Issuer = "https://issuer.example/tenant"
	token.CreationTime = fixedNow.Add(time.Minute)
	token.Lifetime = 600
	token.Description = "phone"
	token.Claims = tokenClaims("key-2", "openid", "stock.read", "stock.write")
	return token
}

// savedResource is the resource the second access token of the refresh token
// fixtures is saved for; the first is the one without a resource.
const savedResource = "https://api.example/orders"

func fullRefreshToken() *models.RefreshToken {
	consumed := fixedNow.Add(20 * time.Second)
	token := &models.RefreshToken{
		CreationTime:           fixedNow.Add(-time.Hour),
		Lifetime:               7200,
		ConsumedTime:           &consumed,
		AccessTokens:           map[string]*models.Token{"": fullToken(), savedResource: changedToken()},
		Subject:                fullPrincipal(),
		ClientId:               "client-a",
		SessionId:              "session-1",
		Description:            "tablet",
		AuthorizedScopes:       []string{"openid", "orders.read", "offline_access"},
		AuthorizedResourceGaps: []string{"https://api.example/orders", "https://api.example/Orders"},
	}
	token.RotatedTo = "handle-2"
	token.DPoPKeyThumbprint = "refresh-key-thumbprint"
	return token
}

func changedRefreshToken() *models.RefreshToken {
	consumed := fixedNow.Add(40 * time.Second)
	token := fullRefreshToken()
	token.CreationTime = fixedNow
	token.Lifetime = 3600
	token.ConsumedTime = &consumed
	token.RotatedTo = "handle-3"
	token.AccessTokens = map[string]*models.Token{"": changedToken(), savedResource: fullToken()}
	token.Description = "phone"
	token.AuthorizedScopes = []string{"openid", "stock.read", "offline_access"}
	token.AuthorizedResourceGaps = []string{"https://api.example/stock"}
	return token
}

func fullDeviceCode() *models.DeviceCode {
	return &models.DeviceCode{
		CreationTime:     fixedNow.Add(-time.Minute),
		Lifetime:         600,
		ClientId:         "client-a",
		Description:      "television",
		IsOpenId:         true,
		IsAuthorized:     true,
		RequestedScopes:  []string{"openid", "orders.read"},
		AuthorizedScopes: []string{"openid"},
		Subject:          fullPrincipal(),
		SessionId:        "session-1",
	}
}

func changedDeviceCode() *models.DeviceCode {
	data := fullDeviceCode()
	data.CreationTime = fixedNow
	data.Lifetime = 300
	data.Description = "projector"
	data.RequestedScopes = []string{"openid", "stock.read", "stock.write"}
	data.AuthorizedScopes = []string{"openid", "stock.read"}
	return data
}

func fullBackchannelRequest() *models.BackchannelAuthenticationRequest {
	polled := fixedNow.Add(10 * time.Second)
	return &models.BackchannelAuthenticationRequest{
		RequestId:                  "request-1",
		ClientId:                   "client-a",
		SubjectId:                  "alice@example.com",
		Subject:                    fullPrincipal(),
		RequestedScopes:            []string{"openid", "orders.read"},
		RequestedResourceGaps:      []string{"https://api.example/orders", "https://api.example/Orders"},
		DeliveryMode:               "ping",
		BindingMessage:             "W4SCT",
		RequestedExpiry:            240,
		Status:                     models.BackchannelAuthenticationRequestStatusPending,
		CreationTime:               fixedNow.Add(-time.Minute),
		ExpirationTime:             fixedNow.Add(3 * time.Minute),
		PollInterval:               5,
		LastPollTime:               &polled,
		ClientNotificationToken:    "notification-token",
		ClientNotificationEndpoint: "https://client.example/notify",
	}
}

func changedBackchannelRequest() *models.BackchannelAuthenticationRequest {
	polled := fixedNow.Add(20 * time.Second)
	data := fullBackchannelRequest()
	data.RequestedScopes = []string{"openid"}
	data.RequestedResourceGaps = []string{"https://api.example/orders"}
	data.BindingMessage = "W4SCT approved"
	data.RequestedExpiry = 120
	data.Status = models.BackchannelAuthenticationRequestStatusApproved
	data.CreationTime = fixedNow
	data.ExpirationTime = fixedNow.Add(2 * time.Minute)
	data.PollInterval = 10
	data.LastPollTime = &polled
	return data
}

func fullPersistedGrant() *models.PersistedGrant {
	expiration, consumed := fixedAlive, fixedNow.Add(10*time.Second)
	return &models.PersistedGrant{
		Key:          "key-1",
		Type:         "refresh_token",
		SubjectId:    "subject-1",
		SessionId:    "session-1",
		ClientId:     "client-a",
		Description:  "tablet",
		CreationTime: fixedNow,
		Expiration:   &expiration,
		ConsumedTime: &consumed,
		Data:         []byte("payload"),
	}
}

func changedPersistedGrant() *models.PersistedGrant {
	expiration, consumed := fixedAlive.Add(time.Hour), fixedNow.Add(20*time.Second)
	grant := fullPersistedGrant()
	grant.Type = "user_consent"
	grant.Description = "phone"
	grant.CreationTime = fixedNow.Add(time.Minute)
	grant.Expiration = &expiration
	grant.ConsumedTime = &consumed
	grant.Data = []byte("other payload")
	return grant
}

// authorizationCodeRoundTrip checks the fields of the named case on a read and
// on a take: the core redeems a code with a take.
//
// Without the challenge a client that does not require PKCE redeems a code
// that asked for it without a verifier. Without the requested resources the
// tokens are valid for every resource of the granted scopes, and without the
// session a revocation by session does not find them.
func authorizationCodeRoundTrip(name string) func(t testing.TB, store storage.AuthorizationCodeStore) {
	return func(t testing.TB, store storage.AuthorizationCodeStore) {
		fields := authorizationCodeFields.of(name)
		expectNoError(t, "store", store.StoreAuthorizationCode(context.Background(), "handle-1", fullAuthorizationCode()))
		got, err := store.GetAuthorizationCode(context.Background(), "handle-1")
		expectNoError(t, "Get", err)
		expectRecord(t, got)
		expectFields(t, "Get", fullAuthorizationCode(), got, fields)
		taken, err := store.TakeAuthorizationCode(context.Background(), "handle-1")
		expectNoError(t, "Take", err)
		expectRecord(t, taken)
		expectFields(t, "Take", fullAuthorizationCode(), taken, fields)
	}
}

// refreshTokenRoundTrip stores stored, then updates it to updated, and gives
// what the store returns after each to check.
func refreshTokenRoundTrip(t testing.TB, store storage.RefreshTokenStore, stored, updated func() *models.RefreshToken, check func(when string, want, got *models.RefreshToken)) {
	t.Helper()
	read := func(when string, want *models.RefreshToken) int {
		t.Helper()
		got, err := store.GetRefreshToken(context.Background(), "handle-1")
		expectNoError(t, "Get "+when, err)
		expectRecord(t, got)
		check(when, want, got)
		return got.Version
	}
	expectNoError(t, "store", store.StoreRefreshToken(context.Background(), "handle-1", stored()))
	version := read("after store", stored())
	expectNoError(t, "update", store.UpdateRefreshToken(context.Background(), "handle-1", updated(), version))
	read("after update", updated())
}

// expectSavedTokens checks the named fields of every access token a refresh
// token carries.
func expectSavedTokens(t testing.TB, when string, want, got *models.RefreshToken, fields []string) {
	t.Helper()
	for _, resource := range slices.Sorted(maps.Keys(want.AccessTokens)) {
		saved := got.AccessTokens[resource]
		if saved == nil {
			t.Fatalf("AccessTokens[%q] %s is missing; entries: %d", resource, when, len(got.AccessTokens))
		}
		for _, difference := range recordcheck.Differences(want.AccessTokens[resource], saved, fields...) {
			t.Errorf("AccessTokens[%q] %s: %s", resource, when, difference)
		}
	}
}

// checkRefreshGrant checks whom and what a refresh token was issued for. The
// core looks the user up by the subject on every refresh, takes the scopes and
// resources from the token, and revokes it by client and by session: a store
// that loses one of them lets a disabled user, a withdrawn scope or a resource
// the user did not authorize through, or hides the token from a revocation.
func checkRefreshGrant(t testing.TB, store storage.RefreshTokenStore) {
	fields := refreshTokenFields.of("GrantRoundTrips")
	refreshTokenRoundTrip(t, store, fullRefreshToken, changedRefreshToken, func(when string, want, got *models.RefreshToken) {
		t.Helper()
		expectFields(t, when, want, got, fields)
	})
}

// checkAccessTokenClaims checks the claims, the type and the confirmation of
// the saved access tokens. The next access token is made from them: without
// the claims it names no user, session or scope, and without the type a token
// bound to a key becomes a bearer token and a reference token becomes a JWT
// that a revocation does not reach.
func checkAccessTokenClaims(t testing.TB, store storage.RefreshTokenStore) {
	fields := savedAccessTokenFields.of("AccessTokenClaimsRoundTrip")
	refreshTokenRoundTrip(t, store, fullRefreshToken, changedRefreshToken, func(when string, want, got *models.RefreshToken) {
		t.Helper()
		expectSavedTokens(t, when, want, got, fields)
	})
}

// checkRefreshRemainingFields checks the fields no other case checks. It also
// checks that a token stored as redeemed is read back as redeemed: the core
// marks tokens through an update only, which ConsumedMarkRoundTrips checks.
func checkRefreshRemainingFields(t testing.TB, store storage.RefreshTokenStore) {
	fields := append(refreshTokenFields.of(remainingFields), refreshTokenFields.of("ConsumedMarkRoundTrips")...)
	saved := savedAccessTokenFields.of(remainingFields)
	refreshTokenRoundTrip(t, store, fullRefreshToken, changedRefreshToken, func(when string, want, got *models.RefreshToken) {
		t.Helper()
		expectFields(t, when, want, got, fields)
		expectSavedTokens(t, when, want, got, saved)
	})
}

// referenceTokenRoundTrip checks the fields of the named case.
//
// The claims of a reference token are all a resource server learns of it.
// Without cnf a token bound to a key is accepted as a bearer token, and
// without sub the token of a disabled user stays active. Several claims of one
// type and a claim that is an object have to survive, too.
func referenceTokenRoundTrip(name string) func(t testing.TB, store storage.ReferenceTokenStore) {
	return func(t testing.TB, store storage.ReferenceTokenStore) {
		expectNoError(t, "store", store.StoreReferenceToken(context.Background(), "handle-1", fullToken()))
		got, err := store.GetReferenceToken(context.Background(), "handle-1")
		expectNoError(t, "Get", err)
		expectRecord(t, got)
		expectFields(t, "Get", fullToken(), got, referenceTokenFields.of(name))
	}
}

func checkDeviceCodeFields(t testing.TB, store storage.DeviceFlowStore) {
	fields := deviceCodeFields.of(remainingFields)
	deviceCodeRoundTrip(t, store, func(when string, want, got *models.DeviceCode) {
		t.Helper()
		expectFields(t, when, want, got, fields)
	})
}

// The claims of a subject name the party that issued them. The claims services
// of a host may decide by it, and the core compares it when it carries claims
// over to a refreshed token. A store that keeps the type and the value alone
// makes every claim one of the local authority, or of nobody.
//
// The cases below look at the claims the store returns. Whether it returns them
// all is for RemainingFieldsRoundTrip: a code or request without its subject is
// refused.

func expectClaimIssuers(t testing.TB, when string, want, got *claims.ClaimsPrincipal) {
	t.Helper()
	for _, difference := range recordcheck.ClaimIssuers(want.Claims(), got.Claims()) {
		t.Errorf("%s: Subject: %s", when, difference)
	}
}

func checkCodeClaimIssuers(t testing.TB, store storage.AuthorizationCodeStore) {
	expectNoError(t, "store", store.StoreAuthorizationCode(context.Background(), "handle-1", fullAuthorizationCode()))
	got, err := store.GetAuthorizationCode(context.Background(), "handle-1")
	expectNoError(t, "Get", err)
	expectRecord(t, got)
	expectClaimIssuers(t, "Get", fullAuthorizationCode().Subject, got.Subject)
	taken, err := store.TakeAuthorizationCode(context.Background(), "handle-1")
	expectNoError(t, "Take", err)
	expectRecord(t, taken)
	expectClaimIssuers(t, "Take", fullAuthorizationCode().Subject, taken.Subject)
}

func checkDeviceCodeClaimIssuers(t testing.TB, store storage.DeviceFlowStore) {
	deviceCodeRoundTrip(t, store, func(when string, want, got *models.DeviceCode) {
		t.Helper()
		expectClaimIssuers(t, when, want.Subject, got.Subject)
	})
}

func checkBackchannelClaimIssuers(t testing.TB, store storage.BackchannelAuthenticationRequestStore) {
	backchannelRequestRoundTrip(t, store, func(when string, want, got *models.BackchannelAuthenticationRequest) {
		t.Helper()
		expectClaimIssuers(t, when, want.Subject, got.Subject)
	})
}

// deviceCodeRoundTrip stores a device code, updates it and takes it, and gives
// what every read returns to check.
func deviceCodeRoundTrip(t testing.TB, store storage.DeviceFlowStore, check func(when string, want, got *models.DeviceCode)) {
	t.Helper()
	read := func(when string, want *models.DeviceCode) int {
		t.Helper()
		byUser, err := store.FindByUserCode(context.Background(), "user-1")
		expectNoError(t, "FindByUserCode "+when, err)
		expectRecord(t, byUser)
		check("FindByUserCode "+when, want, byUser)
		byDevice, err := store.FindByDeviceCode(context.Background(), "device-1")
		expectNoError(t, "FindByDeviceCode "+when, err)
		expectRecord(t, byDevice)
		check("FindByDeviceCode "+when, want, byDevice)
		return byUser.Version
	}
	expectNoError(t, "store", store.StoreDeviceAuthorization(context.Background(), "device-1", "user-1", fullDeviceCode()))
	version := read("after store", fullDeviceCode())
	expectNoError(t, "update", store.UpdateByUserCode(context.Background(), "user-1", changedDeviceCode(), version))
	read("after update", changedDeviceCode())
	taken, err := store.TakeByDeviceCode(context.Background(), "device-1")
	expectNoError(t, "TakeByDeviceCode", err)
	expectRecord(t, taken)
	check("TakeByDeviceCode", changedDeviceCode(), taken)
}

// backchannelRoundTrip checks the fields of the named case.
//
// A request without its expiration can be redeemed for ever, and one without
// its resources yields tokens for every resource of the granted scopes.
func backchannelRoundTrip(name string) func(t testing.TB, store storage.BackchannelAuthenticationRequestStore) {
	return func(t testing.TB, store storage.BackchannelAuthenticationRequestStore) {
		fields := backchannelRequestFields.of(name)
		backchannelRequestRoundTrip(t, store, func(when string, want, got *models.BackchannelAuthenticationRequest) {
			t.Helper()
			expectFields(t, when, want, got, fields)
		})
	}
}

// backchannelRequestRoundTrip stores a request and updates it, as an approval
// writes the whole request again, and gives what a read returns after each to
// check.
func backchannelRequestRoundTrip(t testing.TB, store storage.BackchannelAuthenticationRequestStore, check func(when string, want, got *models.BackchannelAuthenticationRequest)) {
	t.Helper()
	read := func(when string, want *models.BackchannelAuthenticationRequest) int {
		t.Helper()
		got, err := store.FindBackchannelAuthenticationRequest(context.Background(), "request-1")
		expectNoError(t, "Find "+when, err)
		expectRecord(t, got)
		check("Find "+when, want, got)
		return got.Version
	}
	expectNoError(t, "store", store.StoreBackchannelAuthenticationRequest(context.Background(), "request-1", fullBackchannelRequest()))
	version := read("after store", fullBackchannelRequest())
	expectNoError(t, "update", store.UpdateBackchannelAuthenticationRequest(context.Background(), "request-1", changedBackchannelRequest(), version))
	read("after update", changedBackchannelRequest())
}

// checkConsentExpiration checks that a consent keeps its expiration, or the
// lack of one, also when another consent of the same user and client replaces
// it. A consent that loses it is never asked for again.
func checkConsentExpiration(t testing.TB, store storage.UserConsentStore) {
	first, second := fixedNow.Add(time.Hour), fixedNow.Add(2*time.Hour)
	for _, step := range []struct {
		when       string
		expiration *time.Time
	}{
		{"stored with an expiration", &first},
		{"replaced with a later expiration", &second},
		{"replaced without an expiration", nil},
		{"replaced with an expiration again", &first},
	} {
		consent := newConsent("subject-1", "client-a")
		consent.Expiration = step.expiration
		expectNoError(t, "store", store.StoreUserConsent(context.Background(), consent))
		expectConsentFields(t, store, step.when, consent, consentFields.of("ExpirationRoundTrips"))
	}
}

// expectConsentFields checks the named fields of the only consent of a user,
// as read by its client and as listed.
func expectConsentFields(t testing.TB, store storage.UserConsentStore, when string, want *models.Consent, fields []string) {
	t.Helper()
	got, err := store.GetUserConsent(context.Background(), want.SubjectId, want.ClientId)
	expectNoError(t, "Get "+when, err)
	expectRecord(t, got)
	expectFields(t, "Get "+when, want, got, fields)
	listed, err := store.GetAllUserConsents(context.Background(), want.SubjectId)
	expectNoError(t, "GetAll "+when, err)
	if len(listed) != 1 {
		t.Fatalf("GetAll %s returned %d consents, want 1", when, len(listed))
	}
	expectRecord(t, listed[0])
	expectFields(t, "GetAll "+when, want, listed[0], fields)
}

func checkPersistedGrantFields(t testing.TB, store storage.PersistedGrantStore) {
	fields := persistedGrantFields.of(remainingFields)
	for _, step := range []struct {
		when  string
		grant func() *models.PersistedGrant
	}{{"after store", fullPersistedGrant}, {"after the store that replaces it", changedPersistedGrant}} {
		expectNoError(t, "store", store.Store(context.Background(), step.grant()))
		got, err := store.Get(context.Background(), "key-1")
		expectNoError(t, "Get "+step.when, err)
		expectRecord(t, got)
		expectFields(t, "Get "+step.when, step.grant(), got, fields)
		listed, err := store.GetAll(context.Background(), &storage.PersistedGrantFilter{SubjectId: "subject-1"})
		expectNoError(t, "GetAll "+step.when, err)
		if len(listed) != 1 {
			t.Fatalf("GetAll %s returned %d grants, want 1", step.when, len(listed))
		}
		expectRecord(t, listed[0])
		expectFields(t, "GetAll "+step.when, step.grant(), listed[0], fields)
	}
}

// The cases for returned copies write the same record twice, change what the
// caller holds of one, and compare it with the other. So they fail on a record
// that is shared, not on a field the store does not keep. A subject and the
// claims themselves may be shared: they are treated as immutable.

const (
	changedHandle   = "handle-1"
	unchangedHandle = "handle-2"
)

func changeFirst(list []string) {
	if len(list) > 0 {
		list[0] = "changed"
	}
}

func checkCodeCopies(t testing.TB, store storage.AuthorizationCodeStore) {
	change := func(code *models.AuthorizationCode) {
		code.CodeChallenge = "changed"
		changeFirst(code.RequestedScopes)
		changeFirst(code.RequestedResourceGaps)
		if code.Properties != nil {
			code.Properties["tier"] = "changed"
		}
	}
	written := fullAuthorizationCode()
	expectNoError(t, "store", store.StoreAuthorizationCode(context.Background(), changedHandle, written))
	expectNoError(t, "store", store.StoreAuthorizationCode(context.Background(), unchangedHandle, fullAuthorizationCode()))
	want, err := store.GetAuthorizationCode(context.Background(), unchangedHandle)
	expectNoError(t, "Get", err)
	expectRecord(t, want)

	change(written)
	for _, when := range []string{"after changing the stored code", "after changing the code read back"} {
		got, err := store.GetAuthorizationCode(context.Background(), changedHandle)
		expectNoError(t, "Get", err)
		expectRecord(t, got)
		expectFields(t, when, want, got, authorizationCodeFields.required())
		change(got)
	}
}

func changeToken(token *models.Token) {
	if token == nil {
		return
	}
	token.ClientId = "changed"
	changeFirst(token.Audiences)
	changeFirst(token.AllowedSigningAlgorithms)
	if len(token.Claims) > 0 {
		token.Claims[0] = newClaim(wicket.JwtClaimTypesSubject, "changed")
	}
}

func checkRefreshCopies(t testing.TB, store storage.RefreshTokenStore) {
	change := func(token *models.RefreshToken) {
		token.Description = "changed"
		changeFirst(token.AuthorizedScopes)
		changeFirst(token.AuthorizedResourceGaps)
		if token.ConsumedTime != nil {
			*token.ConsumedTime = fixedExpired
		}
		changeToken(token.AccessTokens[""])
		delete(token.AccessTokens, savedResource)
	}
	for _, step := range []struct {
		when  string
		token func() *models.RefreshToken
		write func(handle string, token *models.RefreshToken) error
	}{
		{"store", fullRefreshToken, func(handle string, token *models.RefreshToken) error {
			return store.StoreRefreshToken(context.Background(), handle, token)
		}},
		{"update", changedRefreshToken, func(handle string, token *models.RefreshToken) error {
			return store.UpdateRefreshToken(context.Background(), handle, token, 1)
		}},
	} {
		written := step.token()
		expectNoError(t, step.when, step.write(changedHandle, written))
		expectNoError(t, step.when, step.write(unchangedHandle, step.token()))
		want, err := store.GetRefreshToken(context.Background(), unchangedHandle)
		expectNoError(t, "Get", err)
		expectRecord(t, want)

		change(written)
		for _, when := range []string{"after changing the token given to the ", "after changing the token read back after the "} {
			got, err := store.GetRefreshToken(context.Background(), changedHandle)
			expectNoError(t, "Get", err)
			expectRecord(t, got)
			expectFields(t, when+step.when, want, got, refreshTokenFields.required())
			change(got)
		}
	}
}

func checkReferenceCopies(t testing.TB, store storage.ReferenceTokenStore) {
	written := fullToken()
	expectNoError(t, "store", store.StoreReferenceToken(context.Background(), changedHandle, written))
	expectNoError(t, "store", store.StoreReferenceToken(context.Background(), unchangedHandle, fullToken()))
	want, err := store.GetReferenceToken(context.Background(), unchangedHandle)
	expectNoError(t, "Get", err)
	expectRecord(t, want)

	changeToken(written)
	for _, when := range []string{"after changing the stored token", "after changing the token read back"} {
		got, err := store.GetReferenceToken(context.Background(), changedHandle)
		expectNoError(t, "Get", err)
		expectRecord(t, got)
		expectFields(t, when, want, got, referenceTokenFields.required())
		changeToken(got)
	}
}

// largeIntegerClaims hold integers a float64 cannot hold. A store that decodes
// JSON into any reads them back as other numbers; claims.Claim does not.
func largeIntegerClaims() []*claims.Claim {
	return []*claims.Claim{
		newClaim("employee", int64(1<<53+1)),
		newClaim("balance", int64(math.MinInt64+1)),
		newClaim("account", uint64(math.MaxUint64)),
		newClaim("badge", map[string]any{"ids": []any{int64(7), int64(1<<60 + 1)}}),
	}
}

func checkRefreshLargeIntegers(t testing.TB, store storage.RefreshTokenStore) {
	token := func() *models.RefreshToken {
		refresh := newRefreshToken("client-a")
		refresh.Subject = principalOf(append(subjectClaims("subject-1"), largeIntegerClaims()...)...)
		refresh.AccessTokens = map[string]*models.Token{"": {ClientId: "client-a", Claims: largeIntegerClaims()}}
		return refresh
	}
	refreshTokenRoundTrip(t, store, token, token, func(when string, want, got *models.RefreshToken) {
		t.Helper()
		expectFields(t, when, want, got, []string{"Subject"})
		expectSavedTokens(t, when, want, got, []string{"Claims"})
	})
}

func checkReferenceLargeIntegers(t testing.TB, store storage.ReferenceTokenStore) {
	token := func() *models.Token {
		reference := newReferenceToken("client-a")
		reference.Claims = largeIntegerClaims()
		return reference
	}
	expectNoError(t, "store", store.StoreReferenceToken(context.Background(), "handle-1", token()))
	got, err := store.GetReferenceToken(context.Background(), "handle-1")
	expectNoError(t, "Get", err)
	expectRecord(t, got)
	expectFields(t, "Get", token(), got, []string{"Claims"})
}
