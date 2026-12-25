// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	// backchannelAuthenticationRequestStoreFailureMessage is the message of
	// the Error record written when the backchannel authentication request
	// store fails to store a new request.
	backchannelAuthenticationRequestStoreFailureMessage = "Backchannel authentication request store failed"
	// backchannelAuthenticationRequestIDFailureMessage is the message of the
	// Error record written when no request id can be generated.
	backchannelAuthenticationRequestIDFailureMessage = "Backchannel authentication request id generation failed"
	// backchannelAuthenticationRequestNotificationFailureMessage is the
	// message of the Error record written when the ping notification of a
	// stored request fails.
	backchannelAuthenticationRequestNotificationFailureMessage = "Backchannel authentication request notification failed"
	// backchannelAuthenticationRequestRemovalFailureMessage is the message of
	// the Error record written when a stored request whose ping notification
	// failed cannot be removed.
	backchannelAuthenticationRequestRemovalFailureMessage = "Backchannel authentication request removal failed"
	// backchannelAuthenticationUserValidationFailureMessage is the message of
	// the Error record written when the user validator fails with an error
	// that is no answer to the client.
	backchannelAuthenticationUserValidationFailureMessage = "Backchannel authentication user validation failed"
)

// backchannelAuthenticationRequestRemovalTimeout is the deadline given
// to the removal of a stored request whose ping notification failed.
const backchannelAuthenticationRequestRemovalTimeout = 5 * time.Second

// logBackchannelAuthenticationRequestFailure records a server-side failure
// while creating a backchannel authentication request with the client id and
// one attribute describing the cause only; nothing of the request is logged.
// A store failure is described by its Go type under errorType
// (storeerr.Attr), any other failure by its (redacted) text under error. A
// nil logger records nothing.
func logBackchannelAuthenticationRequestFailure(logger *slog.Logger, message, clientId string, cause slog.Attr) {
	if logger == nil {
		return
	}
	logger.Error(message, slog.String("clientId", clientId), cause)
}

// redactBackchannelAuthenticationRequestError returns err reduced to a text
// without the request id, notification token and notification endpoint of
// request. A *url.Error anywhere in the chain is replaced by the error it
// wraps, since its own text carries the URL.
func redactBackchannelAuthenticationRequestError(err error, request *storage_models.BackchannelAuthenticationRequest) error {
	var urlErr *url.Error
	for errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	secrets := []string{request.RequestId, request.ClientNotificationToken, request.ClientNotificationEndpoint}
	// Longest first: a value that is a prefix of another must not leave the
	// rest of the longer one behind.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	var pairs []string
	for _, secret := range secrets {
		if secret != "" {
			pairs = append(pairs, secret, "[redacted]")
		}
	}
	return errors.New(strings.NewReplacer(pairs...).Replace(err.Error()))
}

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
		if protocolErr := resourceValidationProtocolError(err, wicket.TokenErrorsInvalidTarget, wicket.TokenErrorsInvalidScope); protocolErr != nil {
			return validators_models.NewBackchannelAuthenticationRequestValidationError(protocolErr, "")
		}
		logResourceStoreFailure(v.logger, client.ClientId, err)
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.AuthorizeErrorsServerError, "")
	}
	if !validation.Succeeded() {
		if len(validation.InvalidResourceGaps) > 0 {
			return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidTarget, "")
		}
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidScope, "")
	}
	if !carriesExactlyOneHint(values) {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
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
		return validators_models.NewBackchannelAuthenticationRequestValidationError(v.userValidationAnswer(client.ClientId, err), "")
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
		logBackchannelAuthenticationRequestFailure(v.logger, backchannelAuthenticationRequestIDFailureMessage, client.ClientId, slog.String("error", err.Error()))
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.AuthorizeErrorsServerError, "")
	}
	now := v.clock.Now()
	request := &storage_models.BackchannelAuthenticationRequest{
		RequestId:                  requestID,
		ClientId:                   client.ClientId,
		SubjectId:                  userCtx.LoginHint,
		Subject:                    userCtx.Subject,
		RequestedScopes:            validation.RawScopeValues(),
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
		logBackchannelAuthenticationRequestFailure(v.logger, backchannelAuthenticationRequestStoreFailureMessage, client.ClientId, storeerr.Attr(err))
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.AuthorizeErrorsServerError, "")
	}
	if mode == wicket.BackchannelTokenDeliveryModesPing {
		if err := v.notifications.Notify(ctx, request); err != nil {
			logBackchannelAuthenticationRequestFailure(v.logger, backchannelAuthenticationRequestNotificationFailureMessage, client.ClientId, slog.String("error", redactBackchannelAuthenticationRequestError(err, request).Error()))
			v.removeUnnotifiedRequest(ctx, request)
			return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.AuthorizeErrorsServerError, "")
		}
	}
	result := validators_models.NewBackchannelAuthenticationRequestValidationResult()
	result.Request = request
	result.ExpiresIn = lifetime
	result.Interval = interval
	return result
}

// carriesExactlyOneHint reports whether values names the user with exactly one
// of the three hints, given once (OpenID Connect CIBA Core 1.0, sections 7.1,
// 7.2 and 13). An empty parameter counts as absent, unless it is repeated.
func carriesExactlyOneHint(values url.Values) bool {
	given := 0
	for _, name := range []string{
		wicket.BackchannelAuthenticationRequestLoginHint,
		wicket.BackchannelAuthenticationRequestLoginHintToken,
		wicket.BackchannelAuthenticationRequestIdTokenHint,
	} {
		if len(values[name]) > 1 {
			return false
		}
		if values.Get(name) != "" {
			given++
		}
	}
	return given == 1
}

// userValidationAnswer returns the protocol error for an error of the user
// validator, see validators.BackchannelAuthenticationUserValidator. An error
// that is no protocol error is logged by its type, or by that of the store
// error it holds: its text may repeat the hint.
func (v *BackchannelAuthenticationRequestValidator) userValidationAnswer(clientId string, err error) error {
	for _, answer := range []error{
		wicket.BackchannelAuthenticationErrorsUnknownUserId,
		wicket.BackchannelAuthenticationErrorsExpiredLoginHintToken,
		wicket.TokenErrorsInvalidRequest,
	} {
		if errors.Is(err, answer) {
			return answer
		}
	}
	logBackchannelAuthenticationRequestFailure(v.logger, backchannelAuthenticationUserValidationFailureMessage, clientId, storeerr.Attr(redactedCause(err)))
	if errors.Is(err, wicket.AuthorizeErrorsServerError) {
		return wicket.AuthorizeErrorsServerError
	}
	return wicket.TokenErrorsInvalidRequest
}

// redactedCause returns the error behind the innermost redaction of
// internal/storeerr in the chain of err, or err when it holds none. Its text
// may be a store's own, so only its type may be logged.
func redactedCause(err error) error {
	for {
		var redacted *storeerr.OpError
		if !errors.As(err, &redacted) {
			return err
		}
		err = redacted.Unwrap()
	}
}

// removeUnnotifiedRequest removes a stored request whose ping notification
// failed: the response of the endpoint carries no auth_req_id, and a client
// that did receive it in the failed notification finds the request gone. A
// failure is only logged. The removal survives the cancellation of ctx, which
// a client that goes away causes, but its context has a deadline.
func (v *BackchannelAuthenticationRequestValidator) removeUnnotifiedRequest(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backchannelAuthenticationRequestRemovalTimeout)
	defer cancel()
	if err := v.store.RemoveBackchannelAuthenticationRequest(ctx, request.RequestId); err != nil {
		logBackchannelAuthenticationRequestFailure(v.logger, backchannelAuthenticationRequestRemovalFailureMessage, request.ClientId, storeerr.Attr(err))
	}
}

// BackchannelAuthenticationRequestObjectValidator decorates a backchannel
// authentication request validator so that a signed request object (the
// request parameter) is verified as CIBA Core section 7.1.1 requires: signed
// with one of the client's keys, carrying aud, iss, exp, iat, nbf and jti,
// and holding every authentication request parameter. Once the object is
// verified the wrapped validator sees only the parameters of the object (and
// the request parameter itself); the form copies of the parameters are
// ignored. A request without a request object is refused when the client
// sets RequireRequestObject, and handed over unchanged otherwise.
//
// A client that sends a request object must have registered the algorithm
// it signs with (BackchannelAuthenticationRequestSigningAlgorithm, CIBA Core
// section 4): an object of a client that registered none, or whose header
// alg is not exactly the registered one, is refused before it is verified,
// so its jti is not consumed. The object is then verified with the client's
// keys that name no algorithm other than the registered one, since a key
// that names its own algorithm is used with it whatever the header says;
// the wrapped validator still sees the client as it is.
//
// Once a replay registry is set (SetReplayRegistry), the jti of a verified
// object is registered under the client id before the wrapped validator sees
// the request, so the same jti is accepted once per client until its record
// expires. A failure of the registry is reported as
// validators.ErrRequestObjectReplayUnavailable.
//
// Every other refusal is invalid_request without a description.
type BackchannelAuthenticationRequestObjectValidator struct {
	inner          validators.BackchannelAuthenticationRequestValidator
	requestObjects validators.JwtRequestValidator
	options        *config_options.WicketOptions
	registry       replay.Registry
	clock          services.SystemClock
	logger         *slog.Logger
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

// SetReplayRegistry enables the jti replay check with registry. The record
// of a jti lasts until the later of the object's exp and the current time
// given by clock (the system time when clock is nil), plus
// JwtRequestClockSkew. A registry failure is logged to logger, when not nil,
// with the client id and the type of the error only. A nil registry turns
// the check off. It must be called before the validator serves requests.
func (v *BackchannelAuthenticationRequestObjectValidator) SetReplayRegistry(registry replay.Registry, clock services.SystemClock, logger *slog.Logger) {
	v.registry = registry
	v.clock = clock
	v.logger = logger
}

// ReplayRegistry returns the replay registry set by SetReplayRegistry, or
// nil while the replay check is off.
func (v *BackchannelAuthenticationRequestObjectValidator) ReplayRegistry() replay.Registry {
	return v.registry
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
	invalid := func() *validators_models.BackchannelAuthenticationRequestValidationResult {
		return validators_models.NewBackchannelAuthenticationRequestValidationError(wicket.TokenErrorsInvalidRequest, "")
	}
	if client == nil {
		return v.inner.Validate(ctx, values, client)
	}
	if requestObject == "" {
		if client.RequireRequestObject {
			return invalid()
		}
		return v.inner.Validate(ctx, values, client)
	}
	if v.options != nil && len(requestObject) > v.options.InputLengthRestrictions.Jwt {
		return invalid()
	}
	if v.requestObjects == nil {
		return invalid()
	}
	registered := client.BackchannelAuthenticationRequestSigningAlgorithm
	if registered == "" || !acceptedHeaderAlgorithm(requestObject, []string{registered}) {
		return invalid()
	}
	verifying := *client
	verifying.ClientSecrets = withoutForeignAlgorithmKeys(client.ClientSecrets, []string{registered})
	strict := false
	validation, err := v.requestObjects.Validate(&validators_contexts.JwtRequestValidationContext{
		Client:              &verifying,
		JwtTokenString:      requestObject,
		StrictJarValidation: &strict,
		IncludeJti:          true,
	})
	if err != nil || validation == nil {
		return invalid()
	}
	expiresAt, ok := hasRequestObjectClaims(requestObject)
	if !ok {
		return invalid()
	}
	parameters, jti, ok := requestObjectParameters(validation.Payload)
	if !ok {
		return invalid()
	}
	// The jti is registered after every stateless check and before the
	// wrapped validator stores the request or notifies anyone, so a replayed
	// object leaves no trace.
	if v.registry != nil {
		key, err := replay.Key(replay.PurposeCIBARequestObject(), client.ClientId, jti)
		if err == nil {
			err = v.registry.Register(ctx, key, v.recordUntil(expiresAt))
		}
		switch {
		case err == nil:
		case errors.Is(err, replay.ErrDuplicateHandle):
			return invalid()
		default:
			v.logRegistryFailure(client.ClientId, err)
			return validators_models.NewBackchannelAuthenticationRequestValidationError(validators.ErrRequestObjectReplayUnavailable, "")
		}
	}
	parameters.Set(wicket.BackchannelAuthenticationRequestRequest, requestObject)
	return v.inner.Validate(ctx, parameters, client)
}

// recordUntil is the instant the registry record of a jti may be reclaimed:
// the later of exp and now, plus the tolerated clock skew.
func (v *BackchannelAuthenticationRequestObjectValidator) recordUntil(expiresAt time.Time) time.Time {
	now := time.Now()
	if v.clock != nil {
		now = v.clock.Now()
	}
	until := expiresAt
	if now.After(until) {
		until = now
	}
	if v.options != nil && v.options.JwtRequestClockSkew > 0 {
		until = until.Add(v.options.JwtRequestClockSkew)
	}
	return until
}

// logRegistryFailure records a registry failure. The text of the error may
// carry the registry key, so only its type is recorded.
func (v *BackchannelAuthenticationRequestObjectValidator) logRegistryFailure(clientID string, err error) {
	if v.logger == nil {
		return
	}
	v.logger.Error("CIBA request object could not be registered",
		slog.String("client_id", clientID),
		slog.String("error_type", fmt.Sprintf("%T", err)))
}

// hasRequestObjectClaims reports whether the payload of an already
// verified compact JWS carries exp, iat and nbf, with exp a number, and no
// member whose value is null (a null parameter cannot be rebuilt as a form
// value). It returns the instant exp names, fractional seconds included.
func hasRequestObjectClaims(token string) (time.Time, bool) {
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(raw, &claims); err != nil {
		return time.Time{}, false
	}
	for _, value := range claims {
		if strings.TrimSpace(string(value)) == "null" {
			return time.Time{}, false
		}
	}
	for _, name := range requestObjectTimeClaims {
		if _, ok := claims[name]; !ok {
			return time.Time{}, false
		}
	}
	var exp json.Number
	if err := json.Unmarshal(claims[wicket.JwtClaimTypesExpiration], &exp); err != nil {
		return time.Time{}, false
	}
	seconds, err := exp.Float64()
	if err != nil {
		return time.Time{}, false
	}
	return requestObjectInstant(seconds)
}

// maxRequestObjectInstant bounds an exp so that the record expiry stays
// representable: the last second of year 9999.
const maxRequestObjectInstant = 253402300799

// requestObjectInstant converts a NumericDate to an instant.
func requestObjectInstant(seconds float64) (time.Time, bool) {
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return time.Time{}, false
	}
	if seconds > maxRequestObjectInstant {
		seconds = maxRequestObjectInstant
	}
	if seconds < -maxRequestObjectInstant {
		seconds = -maxRequestObjectInstant
	}
	whole, fraction := math.Modf(seconds)
	return time.Unix(int64(whole), int64(fraction*float64(time.Second))), true
}

// requestObjectParameters rebuilds the authentication request parameters
// from the verified payload and returns them with the jti. The payload must
// carry a non-empty string jti, which is not itself a parameter. It fails on
// a value that is not a string, number or boolean, and on any parameter but
// resource given more than one value.
func requestObjectParameters(payload []*claimspkg.Claim) (url.Values, string, bool) {
	parameters := url.Values{}
	jti := ""
	for _, claim := range payload {
		if claim == nil {
			continue
		}
		if claim.Type == wicket.JwtClaimTypesJwtId {
			if value, ok := claim.Value.(string); ok && value != "" && jti == "" {
				jti = value
				continue
			}
			return nil, "", false
		}
		value, ok := requestObjectParameterValue(claim.Value)
		if !ok {
			return nil, "", false
		}
		parameters.Add(claim.Type, value)
	}
	// Only resource may repeat; the wrapped validator reads every other
	// parameter with Get, which would silently keep the first value.
	for name, list := range parameters {
		if len(list) > 1 && name != wicket.BackchannelAuthenticationRequestResource {
			return nil, "", false
		}
	}
	return parameters, jti, jti != ""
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
