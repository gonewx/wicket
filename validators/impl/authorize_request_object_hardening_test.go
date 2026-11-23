// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/pushedauth"
	storage_models "github.com/gonewx/wicket/storage/models"
	tokjwt "github.com/gonewx/wicket/tokens/jwt"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// hardeningClaim is one payload claim of a stubbed request object.
type hardeningClaim struct {
	claimType string
	value     any
}

// hardeningPayload builds a successful request object validation result
// carrying claims in order; a nil entry of claims stands for a nil claim.
func hardeningPayload(claims ...*hardeningClaim) *validators_models.JwtRequestValidationResult {
	result := validators_models.NewJwtRequestValidationResult()
	for _, c := range claims {
		if c == nil {
			result.Payload = append(result.Payload, nil)
			continue
		}
		result.Payload = append(result.Payload, claimspkg.NewClaim(
			claimspkg.WithClaimType(c.claimType),
			claimspkg.WithClaimValue(c.value),
		))
	}
	return result
}

// hardeningCodeClaims are the request object claims of a valid code request
// of the codeclient test client.
func hardeningCodeClaims() []*hardeningClaim {
	return []*hardeningClaim{
		{wicket.AuthorizeRequestClientId, "codeclient"},
		{wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode},
		{wicket.AuthorizeRequestRedirectUri, "https://server/cb"},
		{wicket.AuthorizeRequestScope, "openid"},
	}
}

func hardeningByValueRequest() url.Values {
	return url.Values{
		wicket.AuthorizeRequestClientId:     {"codeclient"},
		wicket.AuthorizeRequestRequest:      {authzLogRequestJwt},
		wicket.AuthorizeRequestResponseType: {wicket.ResponseTypesCode},
		wicket.AuthorizeRequestRedirectUri:  {"https://server/cb"},
		wicket.AuthorizeRequestScope:        {"openid"},
	}
}

// TestAuthorizeRequestObjectClaimShapes covers request object claims whose
// values are not strings, and nil claims: a non-string response_type or
// client_id is refused as invalid_request_object without a panic, and a nil
// claim is skipped.
func TestAuthorizeRequestObjectClaimShapes(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		claims              []*hardeningClaim
		noOuterResponseType bool
		wantErr             error
	}{
		"numeric client_id": {
			claims: []*hardeningClaim{
				{wicket.AuthorizeRequestClientId, float64(42)},
				{wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode},
			},
			wantErr: wicket.AuthorizeErrorsInvalidRequestObject,
		},
		"array response_type": {
			claims: []*hardeningClaim{
				{wicket.AuthorizeRequestClientId, "codeclient"},
				{wicket.AuthorizeRequestResponseType, []any{wicket.ResponseTypesCode}},
			},
			wantErr: wicket.AuthorizeErrorsInvalidRequestObject,
		},
		// ProcessPayload splits a JSON array into one claim per element.
		"two response_type claims": {
			claims: append(hardeningCodeClaims(),
				&hardeningClaim{wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode}),
			wantErr: wicket.AuthorizeErrorsInvalidRequestObject,
		},
		"two response_type claims, no outer response_type": {
			claims: append(hardeningCodeClaims(),
				&hardeningClaim{wicket.AuthorizeRequestResponseType, wicket.ResponseTypesCode}),
			noOuterResponseType: true,
			wantErr:             wicket.AuthorizeErrorsInvalidRequestObject,
		},
		"non-string response_type, no outer response_type": {
			claims: []*hardeningClaim{
				{wicket.AuthorizeRequestClientId, "codeclient"},
				{wicket.AuthorizeRequestResponseType, float64(1)},
			},
			noOuterResponseType: true,
			wantErr:             wicket.AuthorizeErrorsInvalidRequestObject,
		},
		"nil claim": {
			claims: append([]*hardeningClaim{nil}, append(hardeningCodeClaims(), nil)...),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validator, _ := newPushedTestValidator(t, nil)
			validator.jwtRequestValidator = &stubJwtRequestValidator{result: hardeningPayload(tc.claims...)}

			values := hardeningByValueRequest()
			if tc.noOuterResponseType {
				values.Del(wicket.AuthorizeRequestResponseType)
			}
			result := validator.Validate(context.Background(), values, nil, validators.AuthorizeRequestPhaseEntry)
			if tc.wantErr == nil {
				if result.Error != nil {
					t.Fatalf("Validate error = %v (%s); want a valid request", result.Error, result.Description)
				}
				if slices.Contains(result.ValidatedRequest.RequestObjectValues, nil) {
					t.Fatal("RequestObjectValues carries a nil claim")
				}
				return
			}
			if !errors.Is(result.Error, tc.wantErr) {
				t.Fatalf("Validate error = %v (%s); want %v", result.Error, result.Description, tc.wantErr)
			}
		})
	}
}

// lifetimeCapturingValidator records whether each request object validation
// asked to skip the lifetime checks, and answers with a valid code request.
type lifetimeCapturingValidator struct {
	mu    sync.Mutex
	skips []bool
}

func (v *lifetimeCapturingValidator) Validate(ctx *validators_contexts.JwtRequestValidationContext) (*validators_models.JwtRequestValidationResult, error) {
	v.mu.Lock()
	v.skips = append(v.skips, ctx.SkipLifetimeValidation)
	v.mu.Unlock()
	return hardeningPayload(hardeningCodeClaims()...), nil
}

// fixedReceiptResolver resolves one request_uri and always answers with its
// own receipt, as the pushed authorization service does: a presented receipt
// that does not match is not echoed back.
type fixedReceiptResolver struct {
	parameters url.Values
	receipt    string
}

func (r *fixedReceiptResolver) Resolve(_ context.Context, requestURI string, clientId string, _ string, _ bool) (url.Values, string, error) {
	if requestURI != pushedTestURI || clientId != r.parameters.Get(wicket.AuthorizeRequestClientId) {
		return nil, "", pushedauth.ErrRequestUriInvalid
	}
	return cloneValues(r.parameters), r.receipt, nil
}

func (r *fixedReceiptResolver) Required(*storage_models.Client) bool {
	return false
}

// TestAuthorizeRequestObjectLifetimeSkipGating proves the lifetime checks of
// a request object are skipped only for a pushed request presented again on
// a validated interaction round trip.
func TestAuthorizeRequestObjectLifetimeSkipGating(t *testing.T) {
	t.Parallel()
	pushed := url.Values{
		wicket.AuthorizeRequestClientId: {"codeclient"},
		wicket.AuthorizeRequestRequest:  {authzLogRequestJwt},
	}
	tests := map[string]struct {
		phase    validators.AuthorizeRequestPhase
		values   url.Values
		wantSkip bool
	}{
		"validated round trip": {
			phase: validators.AuthorizeRequestPhaseInteractionReturn,
			values: url.Values{
				wicket.AuthorizeRequestClientId:           {"codeclient"},
				wicket.AuthorizeRequestRequestUri:         {pushedTestURI},
				wicket.AuthorizeRequestPushedEntryReceipt: {"issued"},
			},
			wantSkip: true,
		},
		"entry with the receipt": {
			phase: validators.AuthorizeRequestPhaseEntry,
			values: url.Values{
				wicket.AuthorizeRequestClientId:           {"codeclient"},
				wicket.AuthorizeRequestRequestUri:         {pushedTestURI},
				wicket.AuthorizeRequestPushedEntryReceipt: {"issued"},
			},
		},
		"round trip with a forged receipt": {
			phase: validators.AuthorizeRequestPhaseInteractionReturn,
			values: url.Values{
				wicket.AuthorizeRequestClientId:           {"codeclient"},
				wicket.AuthorizeRequestRequestUri:         {pushedTestURI},
				wicket.AuthorizeRequestPushedEntryReceipt: {"forged"},
			},
		},
		"round trip without a receipt": {
			phase: validators.AuthorizeRequestPhaseInteractionReturn,
			values: url.Values{
				wicket.AuthorizeRequestClientId:   {"codeclient"},
				wicket.AuthorizeRequestRequestUri: {pushedTestURI},
			},
		},
		"push": {
			phase: validators.AuthorizeRequestPhasePush,
			values: url.Values{
				wicket.AuthorizeRequestClientId: {"codeclient"},
				wicket.AuthorizeRequestRequest:  {authzLogRequestJwt},
			},
		},
		"request by value on the round trip": {
			phase:  validators.AuthorizeRequestPhaseInteractionReturn,
			values: hardeningByValueRequest(),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validator, _ := newPushedTestValidator(t, nil)
			validator.SetPushedAuthorization(NewAuthorizeRequestPushedStage(
				&fixedReceiptResolver{parameters: pushed, receipt: "issued"}, nil))
			capturing := &lifetimeCapturingValidator{}
			validator.jwtRequestValidator = capturing

			result := validator.Validate(context.Background(), tc.values, nil, tc.phase)
			if result.Error != nil {
				t.Fatalf("Validate error = %v (%s)", result.Error, result.Description)
			}
			if len(capturing.skips) != 1 {
				t.Fatalf("request object validated %d times, want 1", len(capturing.skips))
			}
			if capturing.skips[0] != tc.wantSkip {
				t.Fatalf("SkipLifetimeValidation = %v, want %v", capturing.skips[0], tc.wantSkip)
			}
		})
	}
}

// hardeningRequestObject signs claims with HS256 under the symmetric key of
// the request object test client.
func hardeningRequestObject(t *testing.T, symmetric []byte, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import(symmetric)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, "sym")
	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), key))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// hardeningLifetimeClaims are valid request object claims whose nbf and exp
// sit at the given offsets from now, with extra claims set or (nil) removed.
func hardeningLifetimeClaims(nbfOffset, expOffset time.Duration, extra map[string]any) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss":       requestObjectTestClient,
		"aud":       requestObjectTestIssuer,
		"nbf":       now.Add(nbfOffset).Unix(),
		"exp":       now.Add(expOffset).Unix(),
		"client_id": requestObjectTestClient,
		"scope":     "openid",
	}
	for name, value := range extra {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	return claims
}

func newSkewedRequestObjectValidator(skew time.Duration) *JwtRequestValidator {
	options := config_options.NewWicketOptions()
	options.JwtRequestClockSkew = skew
	return NewJwtRequestValidator(options, fixedIssuer(requestObjectTestIssuer), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// TestJwtRequestValidatorSkipLifetime proves SkipLifetimeValidation drops the
// exp and nbf checks only: issuer, audience and signature still apply.
func TestJwtRequestValidatorSkipLifetime(t *testing.T) {
	t.Parallel()
	keys := newRequestObjectKeys(t, false)
	other := newRequestObjectKeys(t, false)
	validator := newInnerRequestObjectValidator()

	tests := map[string]struct {
		token   string
		skip    bool
		wantErr bool
	}{
		"expired, checked": {
			token:   hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(-time.Hour, -time.Minute, nil)),
			wantErr: true,
		},
		"expired, skipped": {
			token: hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(-time.Hour, -time.Minute, nil)),
			skip:  true,
		},
		"nbf ahead, checked": {
			token:   hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(time.Hour, 2*time.Hour, nil)),
			wantErr: true,
		},
		"nbf ahead, skipped": {
			token: hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(time.Hour, 2*time.Hour, nil)),
			skip:  true,
		},
		"expired, skipped, wrong audience": {
			token: hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(-time.Hour, -time.Minute,
				map[string]any{"aud": "https://other.example"})),
			skip:    true,
			wantErr: true,
		},
		"expired, skipped, wrong issuer": {
			token: hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(-time.Hour, -time.Minute,
				map[string]any{"iss": "other"})),
			skip:    true,
			wantErr: true,
		},
		"expired, skipped, foreign key": {
			token:   hardeningRequestObject(t, other.symmetric, hardeningLifetimeClaims(-time.Hour, -time.Minute, nil)),
			skip:    true,
			wantErr: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result, err := validator.Validate(&validators_contexts.JwtRequestValidationContext{
				Client:                 keys.client(),
				JwtTokenString:         tc.token,
				SkipLifetimeValidation: tc.skip,
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate = %+v, nil; want an error", result)
				}
				return
			}
			if err != nil || result == nil || len(result.Payload) == 0 {
				t.Fatalf("Validate = %v, %v; want acceptance", result, err)
			}
		})
	}
}

// TestJwtRequestValidatorClockSkew covers WicketOptions.JwtRequestClockSkew:
// a positive skew widens the exp and nbf windows by that much, and a zero or
// negative skew keeps the exact boundaries.
func TestJwtRequestValidatorClockSkew(t *testing.T) {
	t.Parallel()
	keys := newRequestObjectKeys(t, false)

	tests := map[string]struct {
		skew      time.Duration
		nbfOffset time.Duration
		expOffset time.Duration
		wantErr   bool
	}{
		"skew admits a recent exp":        {skew: 30 * time.Second, nbfOffset: -time.Minute, expOffset: -10 * time.Second},
		"skew admits a near nbf":          {skew: 30 * time.Second, nbfOffset: 10 * time.Second, expOffset: time.Minute},
		"skew refuses an older exp":       {skew: 30 * time.Second, nbfOffset: -2 * time.Minute, expOffset: -time.Minute, wantErr: true},
		"skew refuses a farther nbf":      {skew: 30 * time.Second, nbfOffset: time.Minute, expOffset: 2 * time.Minute, wantErr: true},
		"no skew refuses a recent exp":    {nbfOffset: -time.Minute, expOffset: -2 * time.Second, wantErr: true},
		"no skew refuses a near nbf":      {nbfOffset: 3 * time.Second, expOffset: time.Minute, wantErr: true},
		"no skew accepts a valid object":  {nbfOffset: -3 * time.Second, expOffset: time.Minute},
		"negative skew is no skew (exp)":  {skew: -5 * time.Second, nbfOffset: -time.Minute, expOffset: -2 * time.Second, wantErr: true},
		"negative skew is no skew (nbf)":  {skew: -5 * time.Second, nbfOffset: 3 * time.Second, expOffset: time.Minute, wantErr: true},
		"negative skew accepts the valid": {skew: -5 * time.Second, nbfOffset: -3 * time.Second, expOffset: time.Minute},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validator := newSkewedRequestObjectValidator(tc.skew)
			token := hardeningRequestObject(t, keys.symmetric, hardeningLifetimeClaims(tc.nbfOffset, tc.expOffset, nil))
			result, err := validator.Validate(&validators_contexts.JwtRequestValidationContext{
				Client:         keys.client(),
				JwtTokenString: token,
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate = %+v, nil; want an error", result)
				}
				return
			}
			if err != nil || result == nil {
				t.Fatalf("Validate = %v, %v; want acceptance", result, err)
			}
		})
	}
}

const hardeningFilterSentinel = "x-after-jti"

// withExtendedClaimFilter appends an entry after jti to the shared request
// claim filter for the duration of the test, so an in-place removal of jti
// shows up in the shared slice. It returns a copy of the extended filter.
func withExtendedClaimFilter(t *testing.T) []string {
	t.Helper()
	saved := wicket.JwtRequestClaimTypesFilter
	t.Cleanup(func() { wicket.JwtRequestClaimTypesFilter = saved })
	extended := append(slices.Clone(saved), hardeningFilterSentinel)
	wicket.JwtRequestClaimTypesFilter = extended
	return slices.Clone(extended)
}

func hardeningJtiToken(t *testing.T) jwt.Token {
	t.Helper()
	token, err := jwt.NewBuilder().
		Issuer(requestObjectTestClient).
		JwtID("jti-1").
		Claim("scope", "openid").
		Build()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// TestJwtRequestValidatorIncludeJtiKeepsFilter proves ProcessPayload with
// IncludeJti leaves the shared request claim filter untouched.
// Not parallel: it changes a package-level variable.
func TestJwtRequestValidatorIncludeJtiKeepsFilter(t *testing.T) {
	want := withExtendedClaimFilter(t)
	validator := newInnerRequestObjectValidator()

	payload := validator.ProcessPayload(&validators_contexts.JwtRequestValidationContext{IncludeJti: true}, hardeningJtiToken(t))
	if !slices.Equal(wicket.JwtRequestClaimTypesFilter, want) {
		t.Fatalf("JwtRequestClaimTypesFilter = %v, want %v", wicket.JwtRequestClaimTypesFilter, want)
	}
	if !slices.ContainsFunc(payload, func(c *claimspkg.Claim) bool { return c.Type == tokjwt.JwtRegisteredClaimNamesJti }) {
		t.Fatal("jti missing from the payload with IncludeJti")
	}

	payload = validator.ProcessPayload(&validators_contexts.JwtRequestValidationContext{}, hardeningJtiToken(t))
	if slices.ContainsFunc(payload, func(c *claimspkg.Claim) bool { return c.Type == tokjwt.JwtRegisteredClaimNamesJti }) {
		t.Fatal("jti kept in the payload without IncludeJti")
	}
}

// TestJwtRequestValidatorIncludeJtiConcurrent runs ProcessPayload with
// IncludeJti beside readers of the shared filter; under -race a write to the
// shared filter is reported.
// Not parallel: it changes a package-level variable.
func TestJwtRequestValidatorIncludeJtiConcurrent(t *testing.T) {
	want := withExtendedClaimFilter(t)
	validator := newInnerRequestObjectValidator()
	token := hardeningJtiToken(t)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 50 {
				validator.ProcessPayload(&validators_contexts.JwtRequestValidationContext{IncludeJti: true}, token)
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				_ = slices.Clone(wicket.JwtRequestClaimTypesFilter)
			}
		}()
	}
	wg.Wait()
	if !slices.Equal(wicket.JwtRequestClaimTypesFilter, want) {
		t.Fatalf("JwtRequestClaimTypesFilter = %v, want %v", wicket.JwtRequestClaimTypesFilter, want)
	}
}

// TestBackchannelAuthenticationRequestObjectClockSkew proves
// JwtRequestClockSkew applies to CIBA request objects too.
func TestBackchannelAuthenticationRequestObjectClockSkew(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		skew      time.Duration
		nbfOffset time.Duration
		expOffset time.Duration
		wantErr   bool
	}{
		"nbf ahead without skew":           {nbfOffset: 5 * time.Second, expOffset: 5 * time.Minute, wantErr: true},
		"nbf ahead within the skew":        {skew: 30 * time.Second, nbfOffset: 5 * time.Second, expOffset: 5 * time.Minute},
		"nbf ahead beyond the skew window": {skew: 30 * time.Second, nbfOffset: 2 * time.Minute, expOffset: 5 * time.Minute, wantErr: true},
		"exp just passed within the skew":  {skew: 30 * time.Second, nbfOffset: -time.Minute, expOffset: -5 * time.Second},
		"exp passed beyond the skew":       {skew: 30 * time.Second, nbfOffset: -2 * time.Minute, expOffset: -time.Minute, wantErr: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newCIBAObjectScene(t)
			s.options.JwtRequestClockSkew = tc.skew
			requestObject := s.signed(s.claims(map[string]any{
				"nbf": time.Now().Add(tc.nbfOffset).Unix(),
				"exp": time.Now().Add(tc.expOffset).Unix(),
			}))
			result := s.decorated.Validate(context.Background(), url.Values{
				"scope":      {"openid api"},
				"login_hint": {"bob"},
				"request":    {requestObject},
			}, s.client(false))
			if tc.wantErr {
				if !errors.Is(result.Error, wicket.TokenErrorsInvalidRequest) {
					t.Fatalf("error %v; want invalid_request", result.Error)
				}
				return
			}
			s.stored(result)
		})
	}
}
