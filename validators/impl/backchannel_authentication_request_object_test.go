// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	cibaObjectIssuer   = "https://issuer.example"
	cibaObjectClientId = "client"
	cibaResourceOne    = "https://api1.example"
	cibaResourceTwo    = "https://api2.example"
)

// countingCIBAValidator forwards to a CIBA request validator and records the
// parameters it was called with.
type countingCIBAValidator struct {
	inner  validators.BackchannelAuthenticationRequestValidator
	calls  int
	values url.Values
}

func (c *countingCIBAValidator) Validate(ctx context.Context, values url.Values, client *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	c.calls++
	c.values = values
	return c.inner.Validate(ctx, values, client)
}

type cibaObjectScene struct {
	t         *testing.T
	options   *config_options.WicketOptions
	store     *memory.MemoryBackchannelAuthenticationRequestStore
	rsaKey    *rsa.PrivateKey
	symmetric []byte
	inner     *BackchannelAuthenticationRequestValidator
	counting  *countingCIBAValidator
	decorated *BackchannelAuthenticationRequestObjectValidator
}

func newCIBAObjectScene(t *testing.T) *cibaObjectScene {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	symmetric := make([]byte, 64)
	if _, err := rand.Read(symmetric); err != nil {
		t.Fatal(err)
	}
	options := config_options.NewWicketOptions()
	options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPoll, wicket.BackchannelTokenDeliveryModesPing}
	store := memory.NewMemoryBackchannelAuthenticationRequestStore()

	identity := storage_models.NewIdentityResource()
	identity.Name = wicket.StandardScopesOpenId
	scopes := []*storage_models.ApiScope{}
	resources := []*storage_models.ApiResource{}
	for _, name := range []string{"api", "other"} {
		scope := storage_models.NewApiScope()
		scope.Name = name
		scopes = append(scopes, scope)
	}
	for _, name := range []string{cibaResourceOne, cibaResourceTwo} {
		resource := storage_models.NewApiResource()
		resource.Name = name
		resource.Scopes = []string{"api", "other"}
		resources = append(resources, resource)
	}
	resourceStore, err := memory.NewMemoryResourcesStore([]*storage_models.IdentityResource{identity}, resources, scopes)
	if err != nil {
		t.Fatalf("resource store: %v", err)
	}
	inner := NewBackchannelAuthenticationRequestValidator(
		options,
		store,
		NewResourceValidator(resourceStore, NewScopeParser(), slog.Default()),
		loginHintUsers{},
		&cibaTestClock{now: time.Now()},
		slog.Default(),
	)
	jwtRequests := NewJwtRequestValidator(options, nil, slog.Default())
	jwtRequests.SetAudienceUri(cibaObjectIssuer)
	counting := &countingCIBAValidator{inner: inner}
	return &cibaObjectScene{
		t:         t,
		options:   options,
		store:     store,
		rsaKey:    rsaKey,
		symmetric: symmetric,
		inner:     inner,
		counting:  counting,
		decorated: NewBackchannelAuthenticationRequestObjectValidator(counting, NewAsymmetricRequestObjectValidator(jwtRequests), options),
	}
}

func (s *cibaObjectScene) jwkSecret(key jwk.Key) *storage_models.Secret {
	s.t.Helper()
	raw, err := json.Marshal(key)
	if err != nil {
		s.t.Fatal(err)
	}
	secret := storage_models.NewSecret()
	secret.Type = wicket.SecretTypesJsonWebKey
	secret.Value = string(raw)
	return secret
}

func (s *cibaObjectScene) rsaSecret() *storage_models.Secret {
	s.t.Helper()
	imported, err := jwk.Import(s.rsaKey)
	if err != nil {
		s.t.Fatal(err)
	}
	public, err := jwk.PublicKeyOf(imported)
	if err != nil {
		s.t.Fatal(err)
	}
	_ = public.Set(jwk.KeyIDKey, "rsa")
	return s.jwkSecret(public)
}

func (s *cibaObjectScene) symmetricSecret() *storage_models.Secret {
	s.t.Helper()
	key, err := jwk.Import(s.symmetric)
	if err != nil {
		s.t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, "sym")
	_ = key.Set(jwk.AlgorithmKey, jwa.HS256())
	return s.jwkSecret(key)
}

// client registers the RSA public key and the symmetric key unless
// symmetricOnly is set, and RS256 as its request signing algorithm.
func (s *cibaObjectScene) client(symmetricOnly bool) *storage_models.Client {
	client := newCIBAClient(s.t)
	client.ClientId = cibaObjectClientId
	client.BackchannelAuthenticationRequestSigningAlgorithm = "RS256"
	client.AllowedScopes = []string{wicket.StandardScopesOpenId, "api", "other"}
	client.ClientSecrets = []*storage_models.Secret{s.symmetricSecret()}
	if !symmetricOnly {
		client.ClientSecrets = append(client.ClientSecrets, s.rsaSecret())
	}
	return client
}

func (s *cibaObjectScene) claims(extra map[string]any) map[string]any {
	now := time.Now()
	claims := map[string]any{
		"iss":        cibaObjectClientId,
		"aud":        cibaObjectIssuer,
		"exp":        now.Add(time.Minute).Unix(),
		"iat":        now.Unix(),
		"nbf":        now.Add(-time.Second).Unix(),
		"jti":        "jti-1",
		"scope":      "openid api",
		"login_hint": "alice",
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

func cibaSegment(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// signRS256 signs claims with the RSA key under header.
func (s *cibaObjectScene) signRS256(header map[string]any, claims map[string]any) string {
	s.t.Helper()
	input := cibaSegment(s.t, header) + "." + cibaSegment(s.t, claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		s.t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func (s *cibaObjectScene) signed(claims map[string]any) string {
	return s.signRS256(map[string]any{"alg": "RS256", "kid": "rsa"}, claims)
}

// hmacSigned carries an HMAC SHA-256 signature made with the symmetric key
// under the header's algorithm.
func (s *cibaObjectScene) hmacSigned(algorithm string, claims map[string]any) string {
	s.t.Helper()
	input := cibaSegment(s.t, map[string]any{"alg": algorithm, "kid": "sym"}) + "." + cibaSegment(s.t, claims)
	mac := hmac.New(sha256.New, s.symmetric)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *cibaObjectScene) stored(result *validators_models.BackchannelAuthenticationRequestValidationResult) *storage_models.BackchannelAuthenticationRequest {
	s.t.Helper()
	if result.Error != nil || result.Request == nil {
		s.t.Fatalf("validation failed: %v %s", result.Error, result.Description)
	}
	stored, err := s.store.FindBackchannelAuthenticationRequest(context.Background(), result.Request.RequestId)
	if err != nil || stored == nil {
		s.t.Fatalf("find stored request: %v", err)
	}
	return stored
}

func TestBackchannelAuthenticationRequestObjectOffCharacterization(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	hs256 := s.hmacSigned("HS256", s.claims(map[string]any{"scope": "openid other"}))
	for name, requestObject := range map[string]string{"garbage": "garbage", "HS256": hs256} {
		t.Run(name, func(t *testing.T) {
			// The undecorated validator is what the assembly serves while the
			// option is off.
			result := s.inner.Validate(context.Background(), url.Values{
				"scope":      {"openid api"},
				"login_hint": {"bob"},
				"request":    {requestObject},
			}, s.client(false))
			stored := s.stored(result)
			if stored.RequestObject != "" {
				t.Fatalf("stored request object = %q", stored.RequestObject)
			}
			if !slices.Equal(stored.RequestedScopes, []string{"openid", "api"}) || stored.SubjectId != "bob" {
				t.Fatalf("parameters not from the form: scopes %v subject %q", stored.RequestedScopes, stored.SubjectId)
			}
		})
	}
}

func TestBackchannelAuthenticationRequestObjectWithoutRequest(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	values := url.Values{"scope": {"openid api"}, "login_hint": {"bob"}, "binding_message": {"x"}}
	stored := s.stored(s.decorated.Validate(context.Background(), values, s.client(false)))
	if s.counting.calls != 1 || s.counting.values.Encode() != values.Encode() {
		t.Fatalf("inner calls %d with %v; want the form unchanged", s.counting.calls, s.counting.values)
	}
	if stored.SubjectId != "bob" || stored.BindingMessage != "x" || stored.RequestObject != "" {
		t.Fatalf("stored = %#v", stored)
	}
}

func TestBackchannelAuthenticationRequestObjectNilClient(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	result := s.decorated.Validate(context.Background(), url.Values{"request": {"garbage"}}, nil)
	if !errors.Is(result.Error, wicket.TokenErrorsInvalidClient) || s.counting.calls != 1 {
		t.Fatalf("error %v calls %d; want invalid_client from the inner validator", result.Error, s.counting.calls)
	}
}

func TestBackchannelAuthenticationRequestObjectAccepted(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	requestObject := s.signed(s.claims(map[string]any{
		"scope":           "openid other",
		"login_hint":      "carol",
		"binding_message": "from-object",
		"user_code":       "1234",
	}))
	stored := s.stored(s.decorated.Validate(context.Background(), url.Values{
		"scope":      {"openid api"},
		"login_hint": {"bob"},
		"request":    {requestObject},
	}, s.client(false)))
	if !slices.Equal(stored.RequestedScopes, []string{"openid", "other"}) || stored.SubjectId != "carol" ||
		stored.BindingMessage != "from-object" || stored.UserCode != "" {
		t.Fatalf("stored = %#v; want the object's parameters", stored)
	}
	if stored.RequestObject != "" {
		t.Fatalf("stored request object = %q", stored.RequestObject)
	}
	for _, name := range []string{"iss", "aud", "exp", "iat", "nbf", "jti"} {
		if s.counting.values.Has(name) {
			t.Fatalf("inner received %s", name)
		}
	}
}

// The user code and the request object, which can carry it, are secrets nothing
// reads back from the record: the user validator is asked with the request, and
// the store receives neither.
func TestBackchannelRequestKeepsNoUserCodeOrRequestObject(t *testing.T) {
	t.Parallel()
	const userCode = "long-lived-user-code"
	for name, signed := range map[string]bool{"parameters of the form": false, "signed request object": true} {
		t.Run(name, func(t *testing.T) {
			s := newCIBAObjectScene(t)
			users := &recordingUsers{}
			s.inner.users = users
			values, client := url.Values{"scope": {"openid api"}, "login_hint": {"bob"}, "user_code": {userCode}}, s.client(false)
			if signed {
				values = url.Values{"request": {s.signed(s.claims(map[string]any{"user_code": userCode}))}}
			}
			stored := s.stored(s.decorated.Validate(context.Background(), values, client))
			if users.userCode != userCode {
				t.Fatalf("the user validator received the user code %q", users.userCode)
			}
			if stored.UserCode != "" || stored.RequestObject != "" {
				t.Fatalf("stored user code %q, request object %q", stored.UserCode, stored.RequestObject)
			}
			record, err := json.Marshal(stored)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{userCode, values.Get("request")} {
				if secret != "" && strings.Contains(string(record), secret) {
					t.Fatalf("the record holds %q: %s", secret, record)
				}
			}
		})
	}
}

// The user validator receives the user_code of the object, not of the form.
func TestBackchannelAuthenticationRequestObjectUserCode(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		object any
		want   string
	}{"in the object": {"1234", "1234"}, "in the form only": {nil, ""}} {
		t.Run(name, func(t *testing.T) {
			s := newCIBAObjectScene(t)
			users := &recordingUsers{}
			s.inner.users = users
			s.stored(s.decorated.Validate(context.Background(), url.Values{
				"user_code": {"9999"},
				"request":   {s.signed(s.claims(map[string]any{"user_code": tc.object}))},
			}, s.client(false)))
			if users.calls != 1 || users.userCode != tc.want {
				t.Fatalf("%d calls, user_code %q; want %q", users.calls, users.userCode, tc.want)
			}
		})
	}
}

type recordingUsers struct {
	loginHintUsers
	calls    int
	userCode string
}

func (u *recordingUsers) Validate(ctx context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	u.calls++
	u.userCode = validation.UserCode
	return u.loginHintUsers.Validate(ctx, validation)
}

func TestBackchannelAuthenticationRequestObjectIgnoresForm(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	stored := s.stored(s.decorated.Validate(context.Background(), url.Values{
		"scope":           {"openid api"},
		"binding_message": {"x"},
		"request":         {s.signed(s.claims(map[string]any{"scope": "openid other"}))},
	}, s.client(false)))
	if !slices.Equal(stored.RequestedScopes, []string{"openid", "other"}) || stored.BindingMessage != "" {
		t.Fatalf("scopes %v binding message %q; want the object's scope and no binding message", stored.RequestedScopes, stored.BindingMessage)
	}
}

func TestBackchannelAuthenticationRequestObjectRefused(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	now := time.Now()
	header := func(members map[string]any) string {
		return s.signRS256(members, s.claims(nil))
	}
	cases := []struct {
		name          string
		requestObject func() string
		symmetricOnly bool
	}{
		{name: "HS256", requestObject: func() string { return s.hmacSigned("HS256", s.claims(nil)) }},
		{name: "none", requestObject: func() string {
			return cibaSegment(t, map[string]any{"alg": "none"}) + "." + cibaSegment(t, s.claims(nil)) + "."
		}},
		{name: "not compact", requestObject: func() string { return "garbage" }},
		{name: "JSON serialization", requestObject: func() string { return `{"payload":"e30","signatures":[]}` }},
		{name: "header alg differs in case", requestObject: func() string { return header(map[string]any{"Alg": "RS256", "kid": "rsa"}) }},
		{name: "header alg duplicated", requestObject: func() string { return header(map[string]any{"alg": "RS256", "ALG": "none", "kid": "rsa"}) }},
		{name: "header alg not a string", requestObject: func() string { return header(map[string]any{"alg": 256, "kid": "rsa"}) }},
		{name: "disguised RS256 with a symmetric key", requestObject: func() string { return s.hmacSigned("RS256", s.claims(nil)) }, symmetricOnly: true},
		{name: "disguised RS256 beside an RSA key", requestObject: func() string { return s.hmacSigned("RS256", s.claims(nil)) }},
		{name: "missing exp", requestObject: func() string { return s.signed(s.claims(map[string]any{"exp": nil})) }},
		{name: "missing iat", requestObject: func() string { return s.signed(s.claims(map[string]any{"iat": nil})) }},
		{name: "missing nbf", requestObject: func() string { return s.signed(s.claims(map[string]any{"nbf": nil})) }},
		{name: "missing jti", requestObject: func() string { return s.signed(s.claims(map[string]any{"jti": nil})) }},
		{name: "empty jti", requestObject: func() string { return s.signed(s.claims(map[string]any{"jti": ""})) }},
		{name: "iss is not the client", requestObject: func() string { return s.signed(s.claims(map[string]any{"iss": "other"})) }},
		{name: "aud is not the issuer", requestObject: func() string { return s.signed(s.claims(map[string]any{"aud": "https://other.example"})) }},
		{name: "expired", requestObject: func() string {
			return s.signed(s.claims(map[string]any{"exp": now.Add(-time.Minute).Unix()}))
		}},
		{name: "nbf in the future", requestObject: func() string {
			return s.signed(s.claims(map[string]any{"nbf": now.Add(time.Hour).Unix()}))
		}},
		{name: "object carries request", requestObject: func() string { return s.signed(s.claims(map[string]any{"request": "x"})) }},
		{name: "object carries request_uri", requestObject: func() string {
			return s.signed(s.claims(map[string]any{"request_uri": "https://client/request.jwt"}))
		}},
		{name: "claim value is an object", requestObject: func() string { return s.signed(s.claims(map[string]any{"login_hint": map[string]any{}})) }},
		{name: "array element is an object", requestObject: func() string {
			return s.signed(s.claims(map[string]any{"resource": []any{cibaResourceOne, map[string]any{}}}))
		}},
		{name: "scope as an array", requestObject: func() string {
			return s.signed(s.claims(map[string]any{"scope": []string{"openid", "api"}}))
		}},
		{name: "login_hint as an array", requestObject: func() string {
			return s.signed(s.claims(map[string]any{"login_hint": []string{"a", "b"}}))
		}},
		{name: "too long", requestObject: func() string { return strings.Repeat("a", s.options.InputLengthRestrictions.Jwt+1) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counting := &countingCIBAValidator{inner: s.inner}
			decorated := NewBackchannelAuthenticationRequestObjectValidator(counting, s.decorated.requestObjects, s.options)
			result := decorated.Validate(context.Background(), url.Values{
				"scope":      {"openid api"},
				"login_hint": {"bob"},
				"request":    {tc.requestObject()},
			}, s.client(tc.symmetricOnly))
			if !errors.Is(result.Error, wicket.TokenErrorsInvalidRequest) || result.Description != "" {
				t.Fatalf("error %v description %q; want invalid_request without a description", result.Error, result.Description)
			}
			if counting.calls != 0 {
				t.Fatalf("inner validator called %d times", counting.calls)
			}
		})
	}
}

// countingJwtRequestValidator forwards to a request object validator and
// counts the calls.
type countingJwtRequestValidator struct {
	inner validators.JwtRequestValidator
	calls int
}

func (c *countingJwtRequestValidator) Validate(ctx *validators_contexts.JwtRequestValidationContext) (*validators_models.JwtRequestValidationResult, error) {
	c.calls++
	return c.inner.Validate(ctx)
}

func TestBackchannelAuthenticationRequestObjectLengthCheckedFirst(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	signed := s.signed(s.claims(nil))
	decorate := func(limit int) (*BackchannelAuthenticationRequestObjectValidator, *countingJwtRequestValidator) {
		options := *s.options
		restrictions := *s.options.InputLengthRestrictions
		restrictions.Jwt = limit
		options.InputLengthRestrictions = &restrictions
		requestObjects := &countingJwtRequestValidator{inner: s.decorated.requestObjects}
		return NewBackchannelAuthenticationRequestObjectValidator(s.inner, requestObjects, &options), requestObjects
	}

	atLimit, atLimitCalls := decorate(len(signed))
	if result := atLimit.Validate(context.Background(), url.Values{"request": {signed}}, s.client(false)); result.Error != nil {
		t.Fatalf("object at the limit refused: %v %q", result.Error, result.Description)
	}
	if atLimitCalls.calls != 1 {
		t.Fatalf("request object validator called %d times at the limit; want 1", atLimitCalls.calls)
	}

	overLimit, overLimitCalls := decorate(len(signed) - 1)
	result := overLimit.Validate(context.Background(), url.Values{"request": {signed}}, s.client(false))
	if !errors.Is(result.Error, wicket.TokenErrorsInvalidRequest) || result.Description != "" {
		t.Fatalf("error %v description %q; want invalid_request without a description", result.Error, result.Description)
	}
	if overLimitCalls.calls != 0 {
		t.Fatalf("request object validator called %d times over the limit; want 0", overLimitCalls.calls)
	}
}

func TestBackchannelAuthenticationRequestObjectNullClaim(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	// A JSON null cannot be expressed through claims(), whose nil deletes.
	claims := s.claims(nil)
	claims["login_hint"] = json.RawMessage("null")
	result := s.decorated.Validate(context.Background(), url.Values{"request": {s.signed(claims)}}, s.client(false))
	if !errors.Is(result.Error, wicket.TokenErrorsInvalidRequest) || s.counting.calls != 0 {
		t.Fatalf("error %v calls %d; want invalid_request before the inner validator", result.Error, s.counting.calls)
	}
}

func TestBackchannelAuthenticationRequestObjectRequestedExpiryNumber(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	result := s.decorated.Validate(context.Background(), url.Values{
		"request": {s.signed(s.claims(map[string]any{"requested_expiry": 120}))},
	}, s.client(false))
	stored := s.stored(result)
	if result.ExpiresIn != 120 || stored.ExpirationTime.Sub(stored.CreationTime) != 120*time.Second {
		t.Fatalf("expires in %d; want 120", result.ExpiresIn)
	}
	if got := s.counting.values.Get("requested_expiry"); got != "120" {
		t.Fatalf("requested_expiry = %q", got)
	}

	// The client lifetime still caps the requested expiry.
	capped := s.client(false)
	lifetime := 60
	capped.BackchannelAuthenticationLifetime = &lifetime
	result = s.decorated.Validate(context.Background(), url.Values{
		"request": {s.signed(s.claims(map[string]any{"requested_expiry": 120}))},
	}, capped)
	if result.Error != nil || result.ExpiresIn != 60 {
		t.Fatalf("error %v expires in %d; want 60", result.Error, result.ExpiresIn)
	}
}

func TestBackchannelAuthenticationRequestObjectResourceArray(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	stored := s.stored(s.decorated.Validate(context.Background(), url.Values{
		"resource": {cibaResourceOne},
		"request":  {s.signed(s.claims(map[string]any{"resource": []string{cibaResourceOne, cibaResourceTwo}}))},
	}, s.client(false)))
	if !slices.Equal(stored.RequestedResourceGaps, []string{cibaResourceOne, cibaResourceTwo}) {
		t.Fatalf("resource gaps = %v", stored.RequestedResourceGaps)
	}
}

func TestBackchannelAuthenticationRequestObjectScalarValues(t *testing.T) {
	t.Parallel()
	cases := map[any]string{
		"text":             "text",
		true:               "true",
		false:              "false",
		float64(120):       "120",
		float64(1e21):      "1000000000000000000000",
		float64(0.5):       "0.5",
		json.Number("1e2"): "100",
		int64(-7):          "-7",
	}
	for value, want := range cases {
		got, ok := requestObjectParameterValue(value)
		if !ok || got != want {
			t.Fatalf("value %#v = %q, %v; want %q", value, got, ok, want)
		}
	}
	for _, value := range []any{nil, map[string]any{}, []any{"a"}} {
		if _, ok := requestObjectParameterValue(value); ok {
			t.Fatalf("value %#v accepted", value)
		}
	}
}

func TestBackchannelAuthenticationRequestObjectPing(t *testing.T) {
	t.Parallel()
	s := newCIBAObjectScene(t)
	client := s.client(false)
	client.BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
	client.ClientNotificationEndpoint = "https://client.example/ciba"
	stored := s.stored(s.decorated.Validate(context.Background(), url.Values{
		"client_notification_token": {"from-form"},
		"request":                   {s.signed(s.claims(map[string]any{"client_notification_token": "from-object"}))},
	}, client))
	if stored.ClientNotificationToken != "from-object" {
		t.Fatalf("client notification token = %q", stored.ClientNotificationToken)
	}
}

// The notification token is checked as the request object carries it; the form
// copy is ignored.
func TestBackchannelAuthenticationRequestObjectPingToken(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		token any
		valid bool
	}{
		"missing":            {nil, false},
		"1025 characters":    {strings.Repeat("a", 1025), false},
		"illegal characters": {"a b", false},
		"1024 characters":    {strings.Repeat("a", 1024), true},
	} {
		s := newCIBAObjectScene(t)
		client := s.client(false)
		client.BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
		client.ClientNotificationEndpoint = "https://client.example/ciba"
		result := s.decorated.Validate(context.Background(), url.Values{
			"client_notification_token": {"from-form"},
			"request":                   {s.signed(s.claims(map[string]any{"client_notification_token": tt.token}))},
		}, client)
		if s.counting.calls != 1 {
			t.Fatalf("%s: the request object was not accepted: %v", name, result.Error)
		}
		if tt.valid != (result.Error == nil) || !tt.valid && result.Error != wicket.TokenErrorsInvalidRequest {
			t.Errorf("%s: error = %v, valid = %t", name, result.Error, tt.valid)
		}
	}
}
