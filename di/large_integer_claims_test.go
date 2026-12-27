// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// largeClaims are claims a float64 cannot hold, and largeNumbers the JSON a
// client has to receive for them.
func largeClaims() []*claims.Claim {
	return []*claims.Claim{
		claims.NewClaim(claims.WithClaimType("employee"), claims.WithClaimValue(int64(1<<53+1))),
		claims.NewClaim(claims.WithClaimType("account"), claims.WithClaimValue(uint64(math.MaxUint64))),
		claims.NewClaim(claims.WithClaimType("serial"), claims.WithClaimValue(json.Number("123456789012345678901234567890"))),
		claims.NewClaim(claims.WithClaimType("badge"), claims.WithClaimValue(map[string]any{"ids": []int64{7, math.MinInt64}})),
	}
}

var largeNumbers = map[string]string{
	"employee": "9007199254740993",
	"account":  "18446744073709551615",
	"serial":   "123456789012345678901234567890",
	"badge":    `{"ids":[7,-9223372036854775808]}`,
}

type largeClaimUsers struct{}

func (largeClaimUsers) Validate(ctx *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	principal := user("alice")
	for _, claim := range largeClaims() {
		principal.Identities[0].AddClaim(claim)
	}
	ctx.Result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(principal))
	return nil
}

// tokenClaimsProfile answers with the claims of the access token.
type tokenClaimsProfile struct{}

func (tokenClaimsProfile) IsActive(ctx *contexts.IsActiveContext) { ctx.IsActive = true }

func (tokenClaimsProfile) GetProfileData(ctx *contexts.ProfileDataRequestContext) {
	for name := range largeNumbers {
		ctx.IssuedClaims = append(ctx.IssuedClaims, ctx.Subject.FindAll(name)...)
	}
}

// claimRecorder keeps the claims the validator of the host is given.
type claimRecorder struct {
	mu   sync.Mutex
	seen [][]*claims.Claim
}

func (r *claimRecorder) ValidateAccessToken(result *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, result.Claims)
	return result
}

func (r *claimRecorder) ValidateIdentityToken(result *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	return r.ValidateAccessToken(result)
}

func throughJSON[T any](record *T) *T {
	raw, err := json.Marshal(record)
	if err != nil {
		panic(err)
	}
	read := new(T)
	if err := json.Unmarshal(raw, read); err != nil {
		panic(err)
	}
	return read
}

// jsonRefreshTokenStore and jsonReferenceTokenStore read every token back from
// JSON, as a database adapter does.
type jsonRefreshTokenStore struct{ storage.RefreshTokenStore }

func (s jsonRefreshTokenStore) GetRefreshToken(ctx context.Context, handle string) (*models.RefreshToken, error) {
	token, err := s.RefreshTokenStore.GetRefreshToken(ctx, handle)
	if err != nil {
		return nil, err
	}
	return throughJSON(token), nil
}

type jsonReferenceTokenStore struct{ storage.ReferenceTokenStore }

func (s jsonReferenceTokenStore) GetReferenceToken(ctx context.Context, handle string) (*models.Token, error) {
	token, err := s.ReferenceTokenStore.GetReferenceToken(ctx, handle)
	if err != nil {
		return nil, err
	}
	return throughJSON(token), nil
}

// expectLargeNumbers checks the digits of the large claims in a JSON object.
func expectLargeNumbers(t *testing.T, where string, document []byte) {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(document, &members); err != nil {
		t.Fatalf("%s: %v in %s", where, err, document)
	}
	for name, want := range largeNumbers {
		if got := string(members[name]); got != want {
			t.Errorf("%s: %s = %s, want %s", where, name, got, want)
		}
	}
}

func payloadOf(t *testing.T, token string) []byte {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("%q is not a JWT", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestLargeIntegerClaimStaysTheSameNumber(t *testing.T) {
	for _, kind := range []wicket.AccessTokenType{wicket.AccessTokenTypeJwt, wicket.AccessTokenTypeReference} {
		for _, variant := range []struct{ update, hostValidator bool }{{false, true}, {true, true}, {false, false}} {
			t.Run(fmt.Sprintf("%v/update claims %t/host validator %t", map[wicket.AccessTokenType]string{wicket.AccessTokenTypeJwt: "jwt", wicket.AccessTokenTypeReference: "reference"}[kind], variant.update, variant.hostValidator), func(t *testing.T) {
				recorder := &claimRecorder{}
				h := tokenServer(t, func(s *setup) {
					s.client.AccessTokenType, s.client.UpdateAccessTokenClaimsOnRefresh = kind, variant.update
					s.resource.ApiSecrets = []*models.Secret{{Value: utils.Sha256("api"), Type: "SharedSecret"}}
					for name := range largeNumbers {
						s.resource.UserClaims = append(s.resource.UserClaims, name)
					}
					s.config.SetResourceOwnerValidator(largeClaimUsers{})
					s.config.SetProfileProvider(func() services.ProfileService { return tokenClaimsProfile{} })
					if variant.hostValidator {
						s.config.SetCustomTokenValidator(recorder)
					}
					s.config.SetHandleStorage(storage.HandleStorageHashedOnly)
					s.config.SetRefreshTokenStore(jsonRefreshTokenStore{storage_impl.NewRefreshTokenStore()})
					s.config.SetReferenceTokenStore(jsonReferenceTokenStore{storage_impl.NewReferenceTokenStore()})
				})
				send := func(r *http.Request) []byte {
					t.Helper()
					w := httptest.NewRecorder()
					if h.ServeHTTP(w, r); w.Code != 200 {
						t.Fatalf("%s: %d %s", r.URL.Path, w.Code, w.Body)
					}
					return w.Body.Bytes()
				}
				introspect := func(token, accept string) []byte {
					t.Helper()
					form := url.Values{"client_id": {"orders"}, "client_secret": {"api"}, "token": {token}}
					r := httptest.NewRequest("POST", "https://issuer.example/connect/introspect", strings.NewReader(form.Encode()))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.Header.Set("Accept", accept)
					return send(r)
				}
				check := func(when string, body map[string]any) {
					t.Helper()
					token := fmt.Sprint(body["access_token"])
					if kind == wicket.AccessTokenTypeJwt {
						expectLargeNumbers(t, when+" access token", payloadOf(t, token))
					}
					expectLargeNumbers(t, when+" introspection", introspect(token, "application/json"))
					var signed struct {
						Introspection json.RawMessage `json:"token_introspection"`
					}
					if err := json.Unmarshal(payloadOf(t, string(introspect(token, wicket.MediaTypesTokenIntrospectionJwt))), &signed); err != nil {
						t.Fatal(err)
					}
					expectLargeNumbers(t, when+" signed introspection", signed.Introspection)
					r := httptest.NewRequest("GET", "https://issuer.example/connect/userinfo", nil)
					r.Header.Set("Authorization", "Bearer "+token)
					expectLargeNumbers(t, when+" userinfo", send(r))
				}

				code, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "openid api.read offline_access")
				if code != 200 {
					t.Fatalf("%d %v", code, body)
				}
				check("first", body)
				for _, when := range []string{"refreshed", "refreshed again"} {
					code, body = post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", fmt.Sprint(body["refresh_token"]))
					if code != 200 {
						t.Fatalf("%d %v", code, body)
					}
					check(when, body)
				}

				if !variant.hostValidator {
					return
				}
				if len(recorder.seen) != 9 {
					t.Fatalf("the validator of the host was called %d times, want 9", len(recorder.seen))
				}
				for _, seen := range recorder.seen {
					for _, claim := range seen {
						want, large := largeNumbers[claim.Type]
						if !large {
							continue
						}
						if got, err := json.Marshal(claim.Value); err != nil || !bytes.Equal(got, []byte(want)) {
							t.Errorf("the validator of the host was given %s = %s (%T), %v; want %s", claim.Type, got, claim.Value, err, want)
						}
					}
				}
			})
		}
	}
}

// The claims of an identity token presented as a hint are exact as well.
func TestCustomTokenValidatorIsGivenExactIdentityTokenClaims(t *testing.T) {
	recorder := &claimRecorder{}
	var root *di.Root
	h := tokenServer(t, func(s *setup) {
		root = s.root
		openId := models.IdentityResourcesOpenId()
		openId.UserClaims = append(openId.UserClaims, "employee")
		s.config.SetIdentityScopes([]*models.IdentityResource{openId})
		s.client.RedirectUris = []string{"https://app.example/cb"}
		_ = s.client.SetAllowedGrantTypes([]string{"authorization_code", wicket.GrantTypeBackchannelAuthentication})
		s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{check: func(v *validators_models.BackchannelAuthenticationUserValidationContext) error {
			v.Subject.Identities[0].AddClaim(largeClaims()[0])
			return nil
		}})
		s.config.SetCustomTokenValidator(recorder)
	})
	_, body := post(h, "/connect/ciba", "scope", "openid", "login_hint", "alice")
	id := fmt.Sprint(body["auth_req_id"])
	if err := root.NewBackchannelAuthenticationDecisionService().Approve(context.Background(), id, nil, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	_, body = post(h, "/connect/token", "grant_type", wicket.GrantTypeBackchannelAuthentication, "auth_req_id", id)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", authorizeUrl+"&id_token_hint="+fmt.Sprint(body["id_token"]), nil))
	if len(recorder.seen) != 1 {
		t.Fatalf("the validator of the host was called %d times, want 1: %v", len(recorder.seen), body)
	}
	found := false
	for _, claim := range recorder.seen[0] {
		if claim.Type == "employee" {
			found = claim.Value == int64(1<<53+1)
		}
	}
	if !found {
		t.Errorf("the validator of the host was not given the employee number: %v", recorder.seen[0])
	}
}
