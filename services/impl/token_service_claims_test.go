// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

var _ services.SavedTokenClaimsFilter = (*TokenService)(nil)

func newClaim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

func principal(list ...*claims.Claim) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(
		claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims(list)),
	))
}

// aliceClaims is a user as a host signs her in, with claims of the upstream
// identity token among her own.
func aliceClaims() []*claims.Claim {
	return []*claims.Claim{
		newClaim("sub", "alice"), newClaim("auth_time", int64(1700000000)), newClaim("amr", "pwd"), newClaim("amr", "otp"),
		newClaim("acr", "high"), newClaim("idp", "upstream"), newClaim("name", "Alice"), newClaim("email", "alice@example.com"),
		newClaim("role", "admin"), newClaim("role", "reader"), newClaim("tenant", "t1"),
		newClaim("iss", "https://upstream.example"), newClaim("nonce", "upstream-nonce"), newClaim("cnf", "forged"),
	}
}

func scopedResources(identity, api, apiScope []string) *validators_models.ResourceValidationResult {
	openid := storage_models.IdentityResourcesOpenId()
	email := storage_models.NewIdentityResource()
	email.Name = "email"
	email.UserClaims = identity
	scope := storage_models.NewApiScope()
	scope.Name = "orders.read"
	scope.UserClaims = apiScope
	resource := storage_models.NewApiResource()
	resource.Name = "orders"
	resource.Scopes = []string{"orders.read"}
	resource.UserClaims = api
	return validators_models.NewResourceValidationResultWithResources(storage_models.NewResources(
		storage_models.WithResourcesIdentityResources([]*storage_models.IdentityResource{openid, email}),
		storage_models.WithResourcesApiResources([]*storage_models.ApiResource{resource}),
		storage_models.WithResourcesApiScopes([]*storage_models.ApiScope{scope}),
	))
}

func scopedRequest(subject *claims.ClaimsPrincipal, resources *validators_models.ResourceValidationResult, sessionId string) *responses_models.TokenCreationRequest {
	client := storage_models.NewClient()
	client.ClientId = "web"
	return &responses_models.TokenCreationRequest{
		Subject:            subject,
		ValidatedResources: resources,
		ValidatedRequest: &validators_models.ValidatedRequest{
			ClientId: "web", Client: client, SessionId: sessionId, IssuerName: "https://issuer.example",
		},
	}
}

// fixedKeys answers a signing credential of one algorithm.
type fixedKeys struct{ services.KeyMaterialService }

func (fixedKeys) GetSigningCredentials(context.Context, []string) (*tokens.SigningCredentials, error) {
	return &tokens.SigningCredentials{Algorithm: "RS256"}, nil
}

func claimsTokenService(selector services.ClaimsService) *TokenService {
	return NewTokenService(selector, nil, &capturingTokenCreation{}, fixedClock{}, fixedKeys{}, config_options.NewWicketOptions(), nil, nil, nil)
}

func claimValues(list []*claims.Claim, claimType string) []any {
	var out []any
	for _, c := range list {
		if c.Type == claimType {
			out = append(out, c.Value)
		}
	}
	return out
}

// selectorFunc is a host's claims service: both methods answer select.
type selectorFunc func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error)

func (f selectorFunc) GetIdentityTokenClaims(subject *claims.ClaimsPrincipal, _ *validators_models.ResourceValidationResult, _ bool, _ *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	return f(subject)
}

func (f selectorFunc) GetAccessTokenClaims(subject *claims.ClaimsPrincipal, _ *validators_models.ResourceValidationResult, _ *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	return f(subject)
}

func TestAccessTokenCarriesRegisteredClaimsOnly(t *testing.T) {
	t.Parallel()

	always := []string{"sub", "auth_time", "amr", "amr", "acr"}
	issued := []string{"client_id", "scope", "scope", "scope"}
	forged := []string{"iss", "nonce", "cnf"}
	for name, tc := range map[string]struct {
		selector  services.ClaimsService
		resources *validators_models.ResourceValidationResult
		want      []string
	}{
		"nothing registered":           {selector: NewClaimsService(), resources: scopedResources(nil, nil, nil)},
		"without a claims service":     {resources: scopedResources(nil, nil, nil)},
		"identity claims stay out":     {selector: NewClaimsService(), resources: scopedResources([]string{"email"}, nil, nil)},
		"api resource":                 {selector: NewClaimsService(), resources: scopedResources(nil, []string{"role"}, nil), want: []string{"role", "role"}},
		"api scope":                    {selector: NewClaimsService(), resources: scopedResources(nil, nil, []string{"role"}), want: []string{"role", "role"}},
		"both":                         {selector: NewClaimsService(), resources: scopedResources(nil, []string{"role"}, []string{"role"}), want: []string{"role", "role"}},
		"server claims are registered": {selector: NewClaimsService(), resources: scopedResources(nil, forged, forged)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			token, err := claimsTokenService(tc.selector).CreateAccessToken(context.Background(), scopedRequest(principal(aliceClaims()...), tc.resources, ""))
			require.NoError(t, err)
			require.Equal(t, slices.Concat(always, tc.want, issued), claimTypes(token.Claims))
			require.Equal(t, []any{"pwd", "otp"}, claimValues(token.Claims, "amr"))
			if tc.want != nil {
				require.Equal(t, []any{"admin", "reader"}, claimValues(token.Claims, "role"))
			}
		})
	}
}

func TestIdentityTokenCarriesRegisteredClaimsOnly(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		selector services.ClaimsService
		identity []string
		want     []string
	}{
		"nothing registered":           {selector: NewClaimsService()},
		"without a claims service":     {},
		"email":                        {selector: NewClaimsService(), identity: []string{"email"}, want: []string{"email"}},
		"server claims are registered": {selector: NewClaimsService(), identity: []string{"iss", "nonce", "cnf"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := scopedRequest(principal(aliceClaims()...), scopedResources(tc.identity, []string{"role"}, []string{"tenant"}), "s1")
			stateHash, err := utils.CreateHashClaimValue("state", "RS256")
			require.NoError(t, err)
			request.Nonce, request.StateHash = "request-nonce", stateHash
			request.AccessTokenToHash, request.AuthorizationCodeToHash = "access", "code"
			token, err := claimsTokenService(tc.selector).CreateIdentityToken(context.Background(), request)
			require.NoError(t, err)
			require.Equal(t, slices.Concat([]string{"sub", "auth_time", "amr", "amr", "acr"}, tc.want, []string{"nonce", "s_hash", "sid", "at_hash", "c_hash"}), claimTypes(token.Claims))
			atHash, err := utils.CreateHashClaimValue("access", "RS256")
			require.NoError(t, err)
			codeHash, err := utils.CreateHashClaimValue("code", "RS256")
			require.NoError(t, err)
			for claimType, want := range map[string]any{"nonce": "request-nonce", "s_hash": stateHash, "sid": "s1", "at_hash": atHash, "c_hash": codeHash} {
				require.Equal(t, []any{want}, claimValues(token.Claims, claimType), claimType)
			}
		})
	}
}

// createBoth creates an access and an identity token for request.
func createBoth(t *testing.T, svc *TokenService, request *responses_models.TokenCreationRequest) map[string]*storage_models.Token {
	t.Helper()
	access, err := svc.CreateAccessToken(context.Background(), request)
	require.NoError(t, err)
	identity, err := svc.CreateIdentityToken(context.Background(), request)
	require.NoError(t, err)
	return map[string]*storage_models.Token{"access token": access, "identity token": identity}
}

func TestSessionIdOfTokens(t *testing.T) {
	t.Parallel()

	selectors := map[string]services.ClaimsService{
		"default": NewClaimsService(),
		"host leaves sid out": selectorFunc(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
			return subject.FindAll("sub"), nil
		}),
		"host rewrites sid": selectorFunc(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
			return append(subject.FindAll("sub"), newClaim("sid", "rewritten")), nil
		}),
	}
	for name, tc := range map[string]struct {
		request string
		subject []string
		want    []any
	}{
		"request and subject":         {request: "s-request", subject: []string{"s-subject"}, want: []any{"s-request"}},
		"subject only":                {subject: []string{"s-subject"}, want: []any{"s-subject"}},
		"subject with several":        {subject: []string{"s1", "s2"}, want: []any{"s1", "s2"}},
		"request only":                {request: "s-request", want: []any{"s-request"}},
		"neither request nor subject": {},
	} {
		for selectorName, selector := range selectors {
			t.Run(name+"/"+selectorName, func(t *testing.T) {
				t.Parallel()
				list := aliceClaims()
				for _, sid := range tc.subject {
					list = append(list, newClaim("sid", sid))
				}
				for kind, token := range createBoth(t, claimsTokenService(selector), scopedRequest(principal(list...), scopedResources(nil, nil, nil), tc.request)) {
					require.Equal(t, tc.want, claimValues(token.Claims, "sid"), kind)
				}
			})
		}
	}
}

func TestServerClaimsOfHostClaimsServiceAreDropped(t *testing.T) {
	t.Parallel()

	svc := claimsTokenService(selectorFunc(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
		return []*claims.Claim{nil, newClaim("sub", "alice"), newClaim("department", "sales"), newClaim("iss", "x"), newClaim("scope", "all"), newClaim("client_id", "other"), newClaim("jti", "x")}, nil
	}))
	tokens := createBoth(t, svc, scopedRequest(principal(aliceClaims()...), scopedResources(nil, nil, nil), ""))
	require.Equal(t, []string{"sub", "department", "client_id", "scope", "scope", "scope"}, claimTypes(tokens["access token"].Claims))
	require.Equal(t, []any{"web"}, claimValues(tokens["access token"].Claims, "client_id"))
	require.Equal(t, []string{"sub", "department"}, claimTypes(tokens["identity token"].Claims))
}

func TestClaimsServiceFailureRefusesTheToken(t *testing.T) {
	t.Parallel()

	failure := errors.New("directory unavailable")
	svc := claimsTokenService(selectorFunc(func(*claims.ClaimsPrincipal) ([]*claims.Claim, error) { return nil, failure }))
	request := scopedRequest(principal(aliceClaims()...), scopedResources(nil, nil, nil), "")
	access, err := svc.CreateAccessToken(context.Background(), request)
	require.ErrorIs(t, err, failure)
	require.Nil(t, access)
	identity, err := svc.CreateIdentityToken(context.Background(), request)
	require.ErrorIs(t, err, failure)
	require.Nil(t, identity)
	saved, err := svc.FilterSavedTokenClaims(context.Background(), aliceClaims(), request)
	require.ErrorIs(t, err, failure)
	require.Nil(t, saved)
}

func TestTokenWithoutSubjectCarriesServerClaimsOnly(t *testing.T) {
	t.Parallel()

	tokens := createBoth(t, claimsTokenService(NewClaimsService()), scopedRequest(nil, scopedResources([]string{"email"}, []string{"role"}, nil), ""))
	require.Equal(t, []string{"client_id", "scope", "scope", "scope"}, claimTypes(tokens["access token"].Claims))
	require.Empty(t, tokens["identity token"].Claims)
}

func TestNilClaimsAndIncompleteResourcesAreSkipped(t *testing.T) {
	t.Parallel()

	resources := validators_models.NewResourceValidationResult()
	resources.Resources = storage_models.NewResources(
		storage_models.WithResourcesApiResources([]*storage_models.ApiResource{nil, {}}),
		storage_models.WithResourcesApiScopes([]*storage_models.ApiScope{nil, {}}),
		storage_models.WithResourcesIdentityResources([]*storage_models.IdentityResource{nil, {}}),
	)
	for _, unscoped := range []bool{false, true} {
		svc := claimsTokenService(nil)
		svc.SetUnscopedClaims(unscoped)
		for kind, token := range createBoth(t, svc, scopedRequest(principal(nil, newClaim("sub", "alice"), nil), resources, "s1")) {
			require.Equal(t, []any{"alice"}, claimValues(token.Claims, "sub"), kind)
		}
	}
}

func TestUnscopedClaimsCarryTheWholeSubject(t *testing.T) {
	t.Parallel()

	svc := claimsTokenService(selectorFunc(func(*claims.ClaimsPrincipal) ([]*claims.Claim, error) {
		return nil, errors.New("must not be asked")
	}))
	svc.SetUnscopedClaims(true)
	request := scopedRequest(principal(aliceClaims()...), scopedResources(nil, nil, nil), "")
	tokens := createBoth(t, svc, request)
	require.Equal(t, append(claimTypes(aliceClaims()), "client_id", "scope", "scope", "scope"), claimTypes(tokens["access token"].Claims))
	require.Equal(t, claimTypes(aliceClaims()), claimTypes(tokens["identity token"].Claims))

	saved := aliceClaims()
	filtered, err := svc.FilterSavedTokenClaims(context.Background(), saved, request)
	require.NoError(t, err)
	require.Equal(t, saved, filtered)
	filtered[0] = nil
	require.NotNil(t, saved[0], "the saved claims are not shared")
}

func TestConfirmationDoesNotComeFromTheSubject(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]string{"bound": boundConfirmation, "unbound": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			creation := &capturingTokenCreation{}
			svc := NewTokenService(NewClaimsService(), nil, creation, fixedClock{}, nil, config_options.NewWicketOptions(), nil,
				httptest.NewRequest(http.MethodPost, "https://wicket.test/connect/token", nil), &recordingConfirmation{value: value})
			token, err := svc.CreateAccessToken(context.Background(), scopedRequest(principal(aliceClaims()...), scopedResources(nil, []string{"cnf"}, nil), ""))
			require.NoError(t, err)
			_, err = svc.CreateSecurityToken(context.Background(), token)
			require.NoError(t, err)
			require.Equal(t, value, creation.captured.Confirmation)
			require.Empty(t, claimValues(creation.captured.Claims, "cnf"))
		})
	}
}

// Claims keep the order they have on the subject or in the saved token, so
// the first of several sub claims stays the first.
func TestClaimOrderIsKeptOnIssueAndReissue(t *testing.T) {
	t.Parallel()

	list := []*claims.Claim{
		newClaim("role", "admin"), newClaim("sub", "first"), newClaim("email", "dropped"), newClaim("sub", "second"),
		newClaim("sid", "s1"), newClaim("role", "reader"), newClaim("sub", "third"), newClaim("acr", "high"),
	}
	want := []string{"role", "sub", "sub", "sid", "role", "sub", "acr"}
	subs := []any{"first", "second", "third"}
	svc := claimsTokenService(NewClaimsService())
	request := scopedRequest(principal(list...), scopedResources([]string{"role"}, []string{"role"}, nil), "")
	for kind, token := range createBoth(t, svc, request) {
		require.Equal(t, want, claimTypes(token.Claims)[:len(want)], kind)
		require.Equal(t, subs, claimValues(token.Claims, "sub"), kind)
	}
	saved, err := svc.FilterSavedTokenClaims(context.Background(), list, request)
	require.NoError(t, err)
	require.Equal(t, want, claimTypes(saved))
	require.Equal(t, subs, claimValues(saved, "sub"))
}

func TestFilterSavedTokenClaims(t *testing.T) {
	t.Parallel()

	saved := append(aliceClaims(), newClaim("sid", "s1"), newClaim("client_id", "web"), newClaim("scope", "orders.read"), newClaim("jti", "old"), newClaim("department", "sales"))
	kept := []string{"sub", "auth_time", "amr", "amr", "acr", "sid", "client_id", "scope"}
	host := selectorFunc(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
		for _, claimType := range []string{"iss", "nonce", "cnf", "jti", "client_id", "scope"} {
			if subject.FindFirst(claimType) != nil {
				return nil, errors.New("server claim " + claimType + " offered to the claims service")
			}
		}
		for _, c := range subject.Claims() {
			if c.Type == "email" {
				c.Value = "changed in place"
			}
		}
		return []*claims.Claim{newClaim("department", "sales"), newClaim("role", "root"), newClaim("added", "x"), subject.FindFirst("email")}, nil
	})
	for name, tc := range map[string]struct {
		selector  services.ClaimsService
		resources *validators_models.ResourceValidationResult
		want      []string
	}{
		"nothing registered":              {selector: NewClaimsService(), resources: scopedResources([]string{"email"}, nil, nil), want: kept},
		"without a claims service":        {resources: scopedResources(nil, nil, nil), want: kept},
		"role registered":                 {resources: scopedResources(nil, []string{"role"}, nil), want: []string{"sub", "auth_time", "amr", "amr", "acr", "role", "role", "sid", "client_id", "scope"}},
		"host adds and changes no claims": {selector: host, resources: scopedResources(nil, nil, nil), want: append(slices.Clone(kept), "department")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			filtered, err := claimsTokenService(tc.selector).FilterSavedTokenClaims(context.Background(), saved, scopedRequest(nil, tc.resources, ""))
			require.NoError(t, err)
			require.Equal(t, tc.want, claimTypes(filtered))
			require.Equal(t, []any{"alice@example.com"}, claimValues(saved, "email"))
		})
	}

	_, err := claimsTokenService(nil).FilterSavedTokenClaims(context.Background(), saved, nil)
	require.Error(t, err)
}

// Saved claims belong to a user when they name one, and also when only the
// request does: without a prefix they then hold no claim of the client.
func TestFilterSavedTokenClaimsOfAUserWithoutPrefix(t *testing.T) {
	tier := newClaim("tier", "gold")
	for name, tc := range map[string]struct {
		subject *claims.ClaimsPrincipal
		saved   []*claims.Claim
		kept    bool
	}{
		"no user":                 {nil, []*claims.Claim{tier}, true},
		"named by the claims":     {nil, []*claims.Claim{newClaim("sub", "alice"), tier}, false},
		"named by the request":    {principal(newClaim("name", "Alice")), []*claims.Claim{tier}, false},
		"named by both":           {principal(newClaim("sub", "alice")), []*claims.Claim{newClaim("sub", "alice"), tier}, false},
		"no user, an empty claim": {nil, []*claims.Claim{nil, tier}, true},
	} {
		t.Run(name, func(t *testing.T) {
			request := scopedRequest(tc.subject, scopedResources(nil, nil, nil), "")
			request.ValidatedRequest.Subject = tc.subject
			request.ValidatedRequest.Client.AlwaysSendClientClaims = true
			request.ValidatedRequest.Client.ClientClaimsPrefix = ""
			request.ValidatedRequest.ClientClaims = []*claims.Claim{tier}
			filtered, err := claimsTokenService(nil).FilterSavedTokenClaims(context.Background(), tc.saved, request)
			require.NoError(t, err)
			require.Equal(t, tc.kept, slices.ContainsFunc(filtered, func(c *claims.Claim) bool { return c.Type == "tier" }))
		})
	}
}
