// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type BackchannelAuthenticationRequestValidator struct {
	options       *config_options.WicketOptions
	store         storage.BackchannelAuthenticationRequestStore
	resources     validators.ResourceValidator
	users         validators.BackchannelAuthenticationUserValidator
	notifications services.BackchannelAuthenticationNotificationService
	clock         services.SystemClock
	logger        *slog.Logger
}

func NewBackchannelAuthenticationRequestValidator(
	options *config_options.WicketOptions,
	store storage.BackchannelAuthenticationRequestStore,
	resources validators.ResourceValidator,
	users validators.BackchannelAuthenticationUserValidator,
	notifications services.BackchannelAuthenticationNotificationService,
	clock services.SystemClock,
	logger *slog.Logger,
) *BackchannelAuthenticationRequestValidator {
	return &BackchannelAuthenticationRequestValidator{
		options:       options,
		store:         store,
		resources:     resources,
		users:         users,
		notifications: notifications,
		clock:         clock,
		logger:        logger,
	}
}

func (v *BackchannelAuthenticationRequestValidator) Validate(ctx context.Context, values url.Values, client *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	if client == nil {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidClient, "")
	}
	if !utils.Contains(client.AllowedGrantTypes(), wicket.GrantTypeBackchannelAuthentication) {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsUnauthorizedClient, "")
	}
	mode := client.BackchannelTokenDeliveryMode
	if mode == "" {
		mode = wicket.BackchannelTokenDeliveryModesPoll
	}
	if !utils.Contains(v.options.BackchannelAuthentication.AllowedDeliveryModes, mode) {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	if values.Get(wicket.BackchannelAuthenticationRequestRequest) != "" && len(values.Get(wicket.BackchannelAuthenticationRequestRequest)) > v.options.InputLengthRestrictions.Jwt {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	scope := values.Get(wicket.BackchannelAuthenticationRequestScope)
	if scope == "" {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidScope, "")
	}
	if len(scope) > v.options.InputLengthRestrictions.Scope {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidScope, "")
	}
	scopes := utils.ParseScopesString(scope)
	resources := values[wicket.BackchannelAuthenticationRequestResource]
	if utils.AnyPred(resources, func(x string) bool { return len(x) > v.options.InputLengthRestrictions.ResourceGapMaxLength }) {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidTarget, "")
	}
	validation, err := v.resources.ValidateRequestedResources(ctx, &validators_models.ResourceValidationRequest{
		Client:       client,
		Scopes:       scopes,
		ResourceGaps: resources,
	})
	if err != nil {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(err, "")
	}
	if !validation.Succeeded() {
		if len(validation.InvalidResourceGaps) > 0 {
			return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidTarget, "")
		}
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidScope, "")
	}
	userCtx := &validators_models.BackchannelAuthenticationUserValidationContext{
		LoginHint:      values.Get(wicket.BackchannelAuthenticationRequestLoginHint),
		IdTokenHint:    values.Get(wicket.BackchannelAuthenticationRequestIdTokenHint),
		LoginHintToken: values.Get(wicket.BackchannelAuthenticationRequestLoginHintToken),
		Client:         client,
	}
	if tooLong(userCtx.LoginHint, v.options.InputLengthRestrictions.LoginHint) ||
		tooLong(userCtx.IdTokenHint, v.options.InputLengthRestrictions.IdTokenHint) ||
		tooLong(userCtx.LoginHintToken, v.options.InputLengthRestrictions.LoginHintToken) {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	if err := v.users.Validate(ctx, userCtx); err != nil {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	if tooLong(values.Get(wicket.BackchannelAuthenticationRequestBindingMessage), v.options.InputLengthRestrictions.BindingMessage) ||
		tooLong(values.Get(wicket.BackchannelAuthenticationRequestUserCode), v.options.InputLengthRestrictions.UserCode) {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	lifetime := v.options.BackchannelAuthentication.DefaultRequestLifetime
	if client.BackchannelAuthenticationLifetime != nil && *client.BackchannelAuthenticationLifetime > 0 {
		lifetime = *client.BackchannelAuthenticationLifetime
	}
	if raw := strings.TrimSpace(values.Get(wicket.BackchannelAuthenticationRequestRequestedExpiry)); raw != "" {
		requested, err := strconv.Atoi(raw)
		if err != nil || requested <= 0 {
			return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
		}
		if requested < lifetime {
			lifetime = requested
		}
	}
	interval := v.options.BackchannelAuthentication.DefaultPollingInterval
	if client.PollingInterval != nil && *client.PollingInterval > 0 {
		interval = *client.PollingInterval
	}
	requestID, err := newAuthenticationRequestID()
	if err != nil {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(err, "")
	}
	now := v.clock.Now()
	request := &storage_models.BackchannelAuthenticationRequest{
		RequestId:                  requestID,
		ClientId:                   client.ClientId,
		SubjectId:                  userCtx.LoginHint,
		Subject:                    userCtx.Subject,
		RequestedScopes:            scopes,
		RequestedResourceGaps:      resources,
		DeliveryMode:               mode,
		BindingMessage:             values.Get(wicket.BackchannelAuthenticationRequestBindingMessage),
		UserCode:                   values.Get(wicket.BackchannelAuthenticationRequestUserCode),
		RequestObject:              values.Get(wicket.BackchannelAuthenticationRequestRequest),
		Status:                     storage_models.BackchannelAuthenticationRequestStatusPending,
		CreationTime:               now,
		ExpirationTime:             now.Add(time.Duration(lifetime) * time.Second),
		PollInterval:               interval,
		ClientNotificationToken:    values.Get(wicket.BackchannelAuthenticationRequestClientNotificationToken),
		ClientNotificationEndpoint: client.ClientNotificationEndpoint,
	}
	if err := v.store.StoreBackchannelAuthenticationRequest(ctx, requestID, request); err != nil {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(err, "")
	}
	if mode == wicket.BackchannelTokenDeliveryModesPing {
		if err := v.notifications.Notify(request); err != nil {
			return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
		}
	}
	result := validators_models.NewBackchannelAuthenticationRequestValidationResult()
	result.Request = request
	result.ExpiresIn = lifetime
	result.Interval = interval
	return result
}

// BackchannelAuthenticationRequestObjectValidator decorates a backchannel
// authentication request validator so that a signed request object (the
// request parameter) is verified as CIBA Core section 7.1.1 requires: signed
// with one of the client's keys, carrying aud, iss, exp, iat, nbf and jti,
// and holding every authentication request parameter. Once the object is
// verified the wrapped validator sees only the parameters of the object (and
// the request parameter itself); the form copies of the parameters are
// ignored. A request without a request object is handed over unchanged.
// Every refusal is invalid_request without a description.
type BackchannelAuthenticationRequestObjectValidator struct {
	inner          validators.BackchannelAuthenticationRequestValidator
	requestObjects validators.JwtRequestValidator
	options        *config_options.WicketOptions
}

var _ validators.BackchannelAuthenticationRequestValidator = (*BackchannelAuthenticationRequestObjectValidator)(nil)

// NewBackchannelAuthenticationRequestObjectValidator wraps inner; request
// objects are verified by requestObjects.
func NewBackchannelAuthenticationRequestObjectValidator(
	inner validators.BackchannelAuthenticationRequestValidator,
	requestObjects validators.JwtRequestValidator,
	options *config_options.WicketOptions,
) *BackchannelAuthenticationRequestObjectValidator {
	return &BackchannelAuthenticationRequestObjectValidator{
		inner:          inner,
		requestObjects: requestObjects,
		options:        options,
	}
}

// Inner returns the wrapped validator.
func (v *BackchannelAuthenticationRequestObjectValidator) Inner() validators.BackchannelAuthenticationRequestValidator {
	return v.inner
}

// requestObjectTimeClaims are the registered claims a CIBA signed
// authentication request must carry besides iss and aud, which the request
// object validator enforces.
var requestObjectTimeClaims = []string{
	wicket.JwtClaimTypesExpiration,
	wicket.JwtClaimTypesIssuedAt,
	wicket.JwtClaimTypesNotBefore,
}

func (v *BackchannelAuthenticationRequestObjectValidator) Validate(ctx context.Context, values url.Values, client *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	requestObject := values.Get(wicket.BackchannelAuthenticationRequestRequest)
	if client == nil || requestObject == "" {
		return v.inner.Validate(ctx, values, client)
	}
	invalid := func() *validators_models.BackchannelAuthenticationRequestValidationResult {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	if v.options != nil && len(requestObject) > v.options.InputLengthRestrictions.Jwt {
		return invalid()
	}
	if v.requestObjects == nil {
		return invalid()
	}
	strict := false
	validation, err := v.requestObjects.Validate(&validators_contexts.JwtRequestValidationContext{
		Client:              client,
		JwtTokenString:      requestObject,
		StrictJarValidation: &strict,
		IncludeJti:          true,
	})
	if err != nil || validation == nil {
		return invalid()
	}
	if !hasRequestObjectClaims(requestObject) {
		return invalid()
	}
	parameters, ok := requestObjectParameters(validation.Payload)
	if !ok {
		return invalid()
	}
	parameters.Set(wicket.BackchannelAuthenticationRequestRequest, requestObject)
	return v.inner.Validate(ctx, parameters, client)
}

// hasRequestObjectClaims reports whether the payload of an already
// verified compact JWS carries exp, iat and nbf, and no member whose value
// is null (a null parameter cannot be rebuilt as a form value).
func hasRequestObjectClaims(token string) bool {
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return false
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(raw, &claims); err != nil {
		return false
	}
	for _, value := range claims {
		if strings.TrimSpace(string(value)) == "null" {
			return false
		}
	}
	for _, name := range requestObjectTimeClaims {
		if _, ok := claims[name]; !ok {
			return false
		}
	}
	return true
}

// requestObjectParameters rebuilds the authentication request parameters
// from the verified payload. The payload must carry a non-empty string jti,
// which is not itself a parameter. It fails on a value that is not a string,
// number or boolean, and on any parameter but resource given more than one
// value.
func requestObjectParameters(payload []*claimspkg.Claim) (url.Values, bool) {
	parameters := url.Values{}
	jti := false
	for _, claim := range payload {
		if claim == nil {
			continue
		}
		if claim.Type == wicket.JwtClaimTypesJwtId {
			if value, ok := claim.Value.(string); ok && value != "" {
				jti = true
				continue
			}
			return nil, false
		}
		value, ok := requestObjectParameterValue(claim.Value)
		if !ok {
			return nil, false
		}
		parameters.Add(claim.Type, value)
	}
	// Only resource may repeat; the wrapped validator reads every other
	// parameter with Get, which would silently keep the first value.
	for name, list := range parameters {
		if len(list) > 1 && name != wicket.BackchannelAuthenticationRequestResource {
			return nil, false
		}
	}
	return parameters, jti
}

func requestObjectParameterValue(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		return formatRequestObjectNumber(v)
	case float32:
		return formatRequestObjectNumber(float64(v))
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return "", false
		}
		return formatRequestObjectNumber(f)
	case int:
		return strconv.FormatInt(int64(v), 10), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case int32:
		return strconv.FormatInt(int64(v), 10), true
	case uint64:
		return strconv.FormatUint(v, 10), true
	default:
		return "", false
	}
}

func formatRequestObjectNumber(value float64) (string, bool) {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "", false
	}
	return strconv.FormatFloat(value, 'f', -1, 64), true
}

func tooLong(value string, max int) bool {
	return max > 0 && len(value) > max
}

func newAuthenticationRequestID() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
