// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/joseheader"
	"github.com/gonewx/wicket/internal/tokenclaims"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// requestExtensions are the instances of the host that take part in requests.
// All of them are shared by requests and stay open: they belong to the host.
type requestExtensions struct {
	tokenRequest     validators.CustomTokenRequestValidator
	authorizeRequest validators.CustomAuthorizeRequestValidator
	token            validators.CustomTokenValidator
	grants           []validators.ExtensionGrantValidator
	userCodes        []services.UserCodeGenerator
}

// SetCustomTokenRequestValidator sets a validator called once a token request
// has passed the checks of the server. An authorization code or device code is
// used up by then: a client that is refused has to start over.
//
// The validator refuses the request by setting Result.Error or by returning an
// error; Result.Error counts when it does both. The client receives the
// wicket.TokenErrors value the error is or wraps, and invalid_request for any
// other error, whose type is logged. A validators.ErrUnavailable in either place
// is no refusal: the endpoint answers 500. The text of the error is neither sent nor
// logged, so log what an operator needs; Result.Description is sent as it is.
// Result.CustomResponse adds members to the response. The validator is used by
// concurrent requests and is never closed by the server. It panics after Freeze.
func (c *ServerConfig) SetCustomTokenRequestValidator(validator validators.CustomTokenRequestValidator) {
	c.mustBeMutable("SetCustomTokenRequestValidator")
	c.extensions.tokenRequest = validator
}

// SetCustomAuthorizeRequestValidator sets a validator called once an
// authorization request has passed the checks of the server, and again when the
// user returns from the login or consent page. A pushed authorization request
// reaches it when it is pushed as well: no user has logged in then, and an error
// refuses the push. Device authorization and CIBA requests do not reach it.
//
// An error refuses the request: as one of the wicket.AuthorizeErrors values
// when it is or wraps one, otherwise as invalid_request, and its type is logged.
// validators.ErrUnavailable stands for a failure of the validator: the endpoints
// answer 500, and the type of the error is logged at ERROR as well.
// The validator is used by concurrent requests and is never closed by the
// server. It panics after Freeze.
func (c *ServerConfig) SetCustomAuthorizeRequestValidator(validator validators.CustomAuthorizeRequestValidator) {
	c.mustBeMutable("SetCustomAuthorizeRequestValidator")
	c.extensions.authorizeRequest = validator
}

// SetCustomTokenValidator sets a validator called once the server has accepted
// an access token or an identity token presented to it. It refuses the token
// by setting Error on the result to a wicket.ProtectedResourceErrors value, or
// an error that wraps one; the user info endpoint answers with that value. Any
// other error, or a nil result, also refuses the token, as invalid_token, but
// counts as a failure of the validator: it is logged at ERROR, an error by its
// type only. A validator that cannot decide sets validators.ErrUnavailable: the
// endpoints answer 500, except that a logout request goes on as with an invalid
// hint. The validator is used by concurrent requests and is never closed by the
// server. It panics after Freeze.
func (c *ServerConfig) SetCustomTokenValidator(validator validators.CustomTokenValidator) {
	c.mustBeMutable("SetCustomTokenValidator")
	c.extensions.token = validator
}

// SetExtensionGrantValidators sets the validators of further grant types. A
// client uses one when AllowedGrantTypes names it; discovery advertises all of
// them.
//
// A validator refuses the request by setting Result.Error or by returning an
// error, which counts when it does both. The client receives the
// wicket.TokenErrors value the error is or wraps, and invalid_grant for any
// other error, whose type is logged. A validators.ErrUnavailable in either place
// is no refusal: the endpoint answers 500. The text of the error is neither sent
// nor logged; Result.Description is sent with Result.Error as it is.
//
// The validators are used by concurrent requests and are never closed by the
// server. It panics after Freeze, for a nil validator, and for a grant type that
// is empty, named twice or served by the server itself.
func (c *ServerConfig) SetExtensionGrantValidators(grants []validators.ExtensionGrantValidator) {
	c.mustBeMutable("SetExtensionGrantValidators")
	served := []string{
		wicket.GrantTypeAuthorizationCode, wicket.GrantTypeClientCredentials, wicket.GrantTypeRefreshToken, wicket.GrantTypePassword,
		wicket.GrantTypeImplicit, wicket.GrantTypeHybrid, wicket.GrantTypeDeviceCode, wicket.GrantTypeBackchannelAuthentication,
	}
	for _, grant := range grants {
		if grant == nil {
			panic("SetExtensionGrantValidators: a validator is nil")
		}
		if grant.GrantType() == "" || slices.Contains(served, grant.GrantType()) {
			panic(fmt.Sprintf("SetExtensionGrantValidators: %T names the grant type %q, which is empty, repeated or served by the server itself", grant, grant.GrantType()))
		}
		served = append(served, grant.GrantType())
	}
	c.extensions.grants = slices.Clone(grants)
}

// SetUserCodeGenerators sets the generators of device flow user codes. A code
// is made by the first one whose GetUserCodeType equals Client.UserCodeType or,
// where that is empty, WicketOptions.DeviceFlow.DefaultUserCodeType, and by
// the numeric generator of the server otherwise. See services.UserCodeGenerator
// for what a code needs. The generators are used by concurrent requests and are
// never closed by the server. It panics after Freeze and for a nil generator.
func (c *ServerConfig) SetUserCodeGenerators(generators []services.UserCodeGenerator) {
	c.mustBeMutable("SetUserCodeGenerators")
	if slices.Contains(generators, nil) {
		panic("SetUserCodeGenerators: a generator is nil")
	}
	c.extensions.userCodes = slices.Clone(generators)
}

func customTokenRequestValidatorFromProvider(p godi.Provider) validators.CustomTokenRequestValidator {
	host := godi.GetRequired[*ServerConfig](p).extensions.tokenRequest
	if host == nil {
		return validators_impl.NewCustomTokenRequestValidator()
	}
	return hostTokenRequestValidator{host, godi.GetRequired[*slog.Logger](p)}
}

func customAuthorizeRequestValidatorFromProvider(p godi.Provider) validators.CustomAuthorizeRequestValidator {
	host := godi.GetRequired[*ServerConfig](p).extensions.authorizeRequest
	if host == nil {
		return validators_impl.NewCustomAuthorizeRequestValidator()
	}
	return hostAuthorizeRequestValidator{host, godi.GetRequired[*slog.Logger](p)}
}

func customTokenValidatorFromProvider(p godi.Provider) validators.CustomTokenValidator {
	host := godi.GetRequired[*ServerConfig](p).extensions.token
	if host == nil {
		host = validators_impl.NewCustomTokenValidator()
	}
	return hostTokenValidator{host, godi.GetRequired[*slog.Logger](p)}
}

func extensionGrantValidatorFromProvider(p godi.Provider) *validators_impl.ExtensionGrantValidator {
	logger := godi.GetRequired[*slog.Logger](p)
	var grants []validators.ExtensionGrantValidator
	for _, grant := range godi.GetRequired[*ServerConfig](p).extensions.grants {
		grants = append(grants, hostExtensionGrantValidator{grant, logger.With(slog.String("grantType", grant.GrantType()))})
	}
	return validators_impl.NewExtensionGrantValidator(grants, logger)
}

func userCodeServiceFromProvider(p godi.Provider) services.UserCodeService {
	return services_impl.NewUserCodeService(godi.GetRequired[*ServerConfig](p).extensions.userCodes)
}

// tokenErrors are the errors of the token endpoint a validator of the host may
// use.
var tokenErrors = []error{
	wicket.TokenErrorsInvalidRequest,
	wicket.TokenErrorsInvalidClient,
	wicket.TokenErrorsInvalidGrant,
	wicket.TokenErrorsUnauthorizedClient,
	wicket.TokenErrorsUnsupportedGrantType,
	wicket.TokenErrorsUnsupportedResponseType,
	wicket.TokenErrorsInvalidScope,
	wicket.TokenErrorsAuthorizationPending,
	wicket.TokenErrorsAccessDenied,
	wicket.TokenErrorsSlowDown,
	wicket.TokenErrorsExpiredToken,
	wicket.TokenErrorsInvalidTarget,
	wicket.TokenErrorsInvalidDPoPProof,
	wicket.TokenErrorsUseDPoPNonce,
}

// authorizeErrors are those of the authorization endpoint.
var authorizeErrors = []error{
	wicket.AuthorizeErrorsInvalidRequest,
	wicket.AuthorizeErrorsRequestUriNotSupported,
	wicket.AuthorizeErrorsRequestNotSupported,
	wicket.AuthorizeErrorsInvalidRequestObject,
	wicket.AuthorizeErrorsInvalidRequestUri,
	wicket.AuthorizeErrorsConsentRequired,
	wicket.AuthorizeErrorsAccountSelectionRequired,
	wicket.AuthorizeErrorsRegistrationNotSupported,
	wicket.AuthorizeErrorsLoginRequired,
	wicket.AuthorizeErrorsTemporarilyUnavailable,
	wicket.AuthorizeErrorsServerError,
	wicket.AuthorizeErrorsInvalidScope,
	wicket.AuthorizeErrorsUnsupportedResponseType,
	wicket.AuthorizeErrorsAccessDenied,
	wicket.AuthorizeErrorsUnauthorizedClient,
	wicket.AuthorizeErrorsInteractionRequired,
	wicket.AuthorizeErrorsInvalidTarget,
	wicket.AuthorizeErrorsUnmetAuthenticationRequirements,
}

// protectedResourceErrors are those of the endpoints a token is presented to.
var protectedResourceErrors = []error{
	wicket.ProtectedResourceErrorsInvalidToken,
	wicket.ProtectedResourceErrorsExpiredToken,
	wicket.ProtectedResourceErrorsInvalidRequest,
	wicket.ProtectedResourceErrorsInsufficientScope,
}

// protocolError returns the value of known that err is or wraps, and other for
// any other error, which it logs by its type as a failure of validator. The
// text of err goes neither to the client nor to the log.
func protocolError(err error, known []error, other error, validator string, logger *slog.Logger) error {
	for _, candidate := range known {
		if errors.Is(err, candidate) {
			return candidate
		}
	}
	logFailure(validator, err, logger)
	return other
}

// decision returns what the error err of validator stands for:
// validators.ErrUnavailable when the validator could not decide, even if err
// wraps a refusal as well, and the answer of protocolError otherwise. A failure
// is logged by its type.
func decision(err error, known []error, other error, validator string, logger *slog.Logger) error {
	if unavailable(err) {
		logFailure(validator, err, logger)
		return validators.ErrUnavailable
	}
	return protocolError(err, known, other, validator, logger)
}

// unavailable reports whether err says that a validator could not decide.
// validators.ErrUnavailable wraps wicket.AuthorizeErrorsServerError.
func unavailable(err error) bool {
	return errors.Is(err, wicket.AuthorizeErrorsServerError)
}

// logFailure records that validator could not decide, by the type of err alone.
func logFailure(validator string, err error, logger *slog.Logger) {
	logger.Error(validator+" failed", slog.String("errorType", fmt.Sprintf("%T", err)))
}

// logNoResult records that validator neither returned an error nor left a
// result that can be used.
func logNoResult(validator string, logger *slog.Logger) {
	logger.Error(validator + " left no result")
}

const (
	customRequestValidator = "custom request validator"
	customTokenValidator   = "custom token validator"
)

type hostTokenRequestValidator struct {
	host   validators.CustomTokenRequestValidator
	logger *slog.Logger
}

// Validate makes sure that an error of the host refuses the request, and that
// the result can be used whatever the host has put in its place.
func (v hostTokenRequestValidator) Validate(validation *validators_contexts.CustomTokenRequestValidationContext) error {
	// A copy, because the host may also clear the members of the result.
	accepted := *validation.Result
	err := v.host.Validate(validation)
	if validation.Result == nil || validation.Result.ValidationResult == nil {
		validation.Result = &accepted
		if err == nil {
			logNoResult(customRequestValidator, v.logger)
			err = wicket.TokenErrorsInvalidRequest
		}
	}
	if validation.Result.ValidatedRequest == nil {
		validation.Result.ValidatedRequest = accepted.ValidatedRequest
	}
	if validation.Result.Error != nil && !unavailable(err) {
		err = validation.Result.Error
	}
	if err != nil {
		validation.Result.Error = decision(err, tokenErrors, wicket.TokenErrorsInvalidRequest, customRequestValidator, v.logger)
	}
	return nil
}

type hostAuthorizeRequestValidator struct {
	host   validators.CustomAuthorizeRequestValidator
	logger *slog.Logger
}

// Validate returns the protocol error the host refuses the request with. For
// validators.ErrUnavailable the endpoints answer 500 and rely on the validator to
// have recorded the reason, which decision does.
func (v hostAuthorizeRequestValidator) Validate(validation *validators_contexts.CustomAuthorizeRequestValidationContext) error {
	err := v.host.Validate(validation)
	if err == nil {
		return nil
	}
	return decision(err, authorizeErrors, wicket.AuthorizeErrorsInvalidRequest, customRequestValidator, v.logger)
}

type hostExtensionGrantValidator struct {
	host   validators.ExtensionGrantValidator
	logger *slog.Logger
}

func (v hostExtensionGrantValidator) GrantType() string { return v.host.GrantType() }

// Validate makes sure that a refusal of the host names an error of the
// protocol, and that it leaves a result that can be used.
func (v hostExtensionGrantValidator) Validate(validation *validators_contexts.ExtensionGrantValidationContext) error {
	err := v.host.Validate(validation)
	validation.Result = checkedGrant(validation.Result, err, "extension grant validator", v.logger)
	return nil
}

// checkedGrant returns what validator, which left result and returned err, has
// decided: result itself, with an error of the protocol in place of its own, or
// a refusal. The result a validator starts with is a refusal already, so an
// error it returns counts before what the result says. A failure counts before
// either, wherever it is given, and takes nothing over from the result.
func checkedGrant(result *validators_models.GrantValidationResult, err error, validator string, logger *slog.Logger) *validators_models.GrantValidationResult {
	if result != nil && result.ValidationResult != nil && unavailable(result.Error) {
		err = result.Error
	}
	switch {
	case err != nil:
		result = validators_models.NewGrantValidationResult()
	case result == nil || result.ValidationResult == nil:
		logNoResult(validator, logger)
		result = validators_models.NewGrantValidationResult()
		err = wicket.TokenErrorsInvalidGrant
	default:
		err = result.Error
	}
	if err != nil {
		result.Error = decision(err, tokenErrors, wicket.TokenErrorsInvalidGrant, validator, logger)
	}
	return result
}

// hostTokenValidator hands an accepted token to host. It is the one place that
// every accepted token passes before its claims are used, so the integers that
// decoding a JWT has rounded are restored here, before host sees them, and a JWT
// with a crit header or with content that is not one JSON object is refused.
type hostTokenValidator struct {
	host   validators.CustomTokenValidator
	logger *slog.Logger
}

func (v hostTokenValidator) ValidateAccessToken(result *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	if refused := v.refusedForm(result.Jwt); refused != nil {
		return refused
	}
	result.Claims = tokenclaims.RestoreIntegers(result.Claims, result.Jwt)
	return v.orRefused(v.host.ValidateAccessToken(result))
}

func (v hostTokenValidator) ValidateIdentityToken(result *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	if refused := v.refusedForm(result.Jwt); refused != nil {
		return refused
	}
	result.Claims = tokenclaims.RestoreIntegers(result.Claims, result.Jwt)
	return v.orRefused(v.host.ValidateIdentityToken(result))
}

// refusedForm returns the refusal of a JWT whose form is not accepted, or nil.
// A reference token has no JWT.
func (v hostTokenValidator) refusedForm(token string) *validators_models.TokenValidationResult {
	if token == "" {
		return nil
	}
	err := joseheader.CheckForm(token)
	if err == nil {
		return nil
	}
	v.logger.Info("JWT token validation error", slog.String("error", err.Error()))
	refused := validators_models.NewTokenValidationResult()
	refused.Error = wicket.ProtectedResourceErrorsInvalidToken
	return refused
}

// orRefused returns answer, or a refusal when the host gave no usable one. The
// error of a refusal is replaced by the protocol error it is or wraps, so that
// what handles it later needs no other; any other error is a failure of the
// host, which decision tells apart from one that kept the host from deciding.
func (v hostTokenValidator) orRefused(answer *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	if answer == nil || answer.ValidationResult == nil {
		logNoResult(customTokenValidator, v.logger)
		answer = validators_models.NewTokenValidationResult()
		answer.Error = wicket.ProtectedResourceErrorsInvalidToken
	} else if answer.Error != nil {
		answer.Error = decision(answer.Error, protectedResourceErrors, wicket.ProtectedResourceErrorsInvalidToken, customTokenValidator, v.logger)
	}
	return answer
}
