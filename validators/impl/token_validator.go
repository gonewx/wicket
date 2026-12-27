// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	claimspkg "github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/publickey"
	"github.com/gonewx/wicket/internal/sessionstate"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	storage "github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// TokenValidator  for the token validator
type TokenValidator struct {
	logger                     *slog.Logger
	options                    *config_options.WicketOptions
	issuerNameService          services.IssuerNameService
	referenceTokenStore        storage.ReferenceTokenStore
	customValidator            validators.CustomTokenValidator
	clients                    storage.ClientStore
	profile                    services.ProfileService
	keys                       services.KeyMaterialService
	sessionCoordinationService services.SessionCoordinationService
	clock                      services.SystemClock
}

func NewTokenValidator(
	logger *slog.Logger,
	options *config_options.WicketOptions,
	issuerNameService services.IssuerNameService,
	referenceTokenStore storage.ReferenceTokenStore,
	customValidator validators.CustomTokenValidator,
	clients storage.ClientStore,
	profile services.ProfileService,
	keys services.KeyMaterialService,
	sessionCoordinationService services.SessionCoordinationService,
	clock services.SystemClock,
) *TokenValidator {
	return &TokenValidator{
		logger:                     logger,
		options:                    options,
		issuerNameService:          issuerNameService,
		referenceTokenStore:        referenceTokenStore,
		customValidator:            customValidator,
		clients:                    clients,
		profile:                    profile,
		keys:                       keys,
		sessionCoordinationService: sessionCoordinationService,
		clock:                      clock,
	}
}

// ValidateAccessToken Validates an access token. A non-nil error reports an
// infrastructure failure so the caller can distinguish it from an invalid-token
// result.
func (v *TokenValidator) ValidateAccessToken(ctx context.Context, token string, expectedScope string) (*validators_models.TokenValidationResult, error) {
	v.logger.Debug("Start access token validation")

	result := validators_models.NewTokenValidationResult()

	if strings.Contains(token, ".") {
		if len(token) > v.options.InputLengthRestrictions.Jwt {
			result.Error = wicket.ProtectedResourceErrorsInvalidToken
			result.Description = "Token too long"
			return result, nil
		}

		keys, err := v.keys.GetValidationKeys(ctx)
		if err != nil {
			v.logger.Log(ctx, storeerr.Level(ctx, err), "Error getting validation keys", storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
			return nil, err
		}

		result, err = v.validateJwt(ctx, token, keys, true, "")
		if err != nil {
			return nil, err
		}
	} else {
		if len(token) > v.options.InputLengthRestrictions.TokenHandle {
			v.logger.Info("token handle too long")

			result.Error = wicket.ProtectedResourceErrorsInvalidToken
			result.Description = "Token handle too long"
			return result, nil
		}

		var err error
		result, err = v.validateReferenceAccessToken(ctx, token)
		if err != nil {
			return nil, err
		}
	}

	if result.Error != nil {
		return result, nil
	}

	// make sure client is still active (if client_id claim is present)
	clientClaim := utils.FirstOrDefaultPred(result.Claims, func(c *claimspkg.Claim) bool {
		return c.Type == wicket.JwtClaimTypesClientId
	})

	if clientClaim != nil {
		client, err := extensions.FindEnabledClientById(ctx, v.clients, clientClaim.Value.(string))
		if err != nil && !extensions.IsClientRejected(err) {
			v.logger.Log(ctx, storeerr.Level(ctx, err), "Client store failed while loading client", slog.String("clientId", clientClaim.Value.(string)), storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
			return nil, err
		}
		if err != nil || client == nil {
			v.logger.Info("Client deleted or disabled", slog.String("clientId", clientClaim.Value.(string)))
			return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
		}

	}

	// make sure user is still active (if sub claim is present)
	subClaim := utils.FirstOrDefaultPred(result.Claims, func(c *claimspkg.Claim) bool {
		return c.Type == wicket.JwtClaimTypesSubject
	})

	if subClaim != nil {
		principal := claims.NewClaimsPrincipal(
			claims.WithClaimsPrincipalIdentity(
				claims.NewClaimsIdentity(
					claims.WithAuthenticationType("tokenvalidator"),
					claims.WithClaims(result.Claims),
				),
			),
		)

		if result.ReferenceTokenId != "" && len(principal.Identities) > 0 {
			principal.Identities[0].AddClaim(
				claims.NewClaim(
					claims.WithClaimType(wicket.JwtClaimTypesReferenceTokenId),
					claims.WithClaimValue(result.ReferenceTokenId),
				),
			)
		}

		isActiveCtx := contexts.NewIsActiveContext(principal, result.Client, wicket.ProfileIsActiveCallersAccessTokenValidation)
		v.profile.IsActive(isActiveCtx)

		if !isActiveCtx.IsActive {
			v.logger.Info("User marked as not active", slog.String("subjectId", subClaim.Value.(string)))
			return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
		}

		sub := subClaim.Value.(string)
		sid := principal.FindFirst(wicket.JwtClaimTypesSessionId)
		if sid != nil {
			sessionId, ok := sid.Value.(string)
			if !ok {
				sessionId = ""
			}
			sessionResult, err := v.sessionCoordinationService.ValidateSession(ctx,
				&services.SessionValidationRequest{
					SubjectId: sub,
					SessionId: sessionId,
					Client:    result.Client,
					Type:      services.SessionValidationTypeAccessToken,
				},
			)

			if err != nil {
				return nil, err
			}
			if !sessionResult {
				v.logger.Info("Server-side session invalid for subject Id and session Id.", slog.String("subjectId", sub), slog.String("sessionIdPrefix", sessionstate.LoggableID(sessionId)))
				return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
			}
		}
	}

	// check expected scope(s)
	if expectedScope != "" {
		scope := utils.FirstOrDefaultPred(result.Claims, func(c *claimspkg.Claim) bool {
			return c.Type == wicket.JwtClaimTypesScope && c.Value == expectedScope
		})
		if scope == nil {
			v.logger.Info("Checking for expected scopefailed", slog.String("expectedScope", expectedScope))
			return v.invalid(wicket.ProtectedResourceErrorsInsufficientScope), nil
		}
	}

	v.logger.Debug("Calling into custom token validator", slog.String("type", fmt.Sprintf("%T", v.customValidator)))

	customResult := v.customValidator.ValidateAccessToken(result)
	if customResult.Error != nil {
		v.logger.Info("Custom validator failed", slog.String("type", customResult.Error.Error()))
		return customResult, nil
	}

	return customResult, nil
}

// ValidateIdentityToken Validates an identity token. A non-nil error reports an
// infrastructure failure so the caller can distinguish it from an invalid-token
// result.
func (v *TokenValidator) ValidateIdentityToken(ctx context.Context, token string, clientId string, validateLifetime bool) (*validators_models.TokenValidationResult, error) {
	v.logger.Debug("Start identity token validation")

	if len(token) > v.options.InputLengthRestrictions.Jwt {
		v.logger.Info("JWT too long")
		return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
	}

	if clientId == "" {
		var err error
		clientId, err = v.getClientIdFromJwt(token)
		if err != nil || clientId == "" {
			v.logger.Info("No clientId supplied, can't find id in identity token.")
			return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
		}
	}

	client, err := extensions.FindEnabledClientById(ctx, v.clients, clientId)
	if err != nil && !extensions.IsClientRejected(err) {
		v.logger.Log(ctx, storeerr.Level(ctx, err), "Client store failed while loading client", slog.String("clientId", clientId), storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
		return nil, err
	}
	if err != nil || client == nil {
		v.logger.Info("Unknown or disabled client", slog.String("clientId", clientId))
		return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
	}

	v.logger.Debug("Client found", slog.String("clientId", clientId), slog.String("clientName", client.ClientName))

	keys, err := v.keys.GetValidationKeys(ctx)
	if err != nil {
		v.logger.Error("No validate keys")
		return nil, err
	}

	result, err := v.validateJwt(ctx, token, keys, validateLifetime, clientId)
	if err != nil {
		return nil, err
	}

	// An invalid result must not carry the client: the client id was read from
	// the unverified token, so attaching it would let a forged token name one.
	if result.Error != nil {
		return result, nil
	}

	result.Client = client

	v.logger.Debug("Calling into custom token validator", slog.String("type", fmt.Sprintf("%T", v.customValidator)))

	customResult := v.customValidator.ValidateIdentityToken(result)

	if customResult.Error != nil {
		v.logger.Debug("Custom validator failed:", slog.String("error", customResult.Error.Error()))
		return customResult, nil
	}

	return customResult, nil
}

// errValidationKeySetup marks a parseJwt failure caused by the server-side
// validation keys rather than by the token being validated.
var errValidationKeySetup = errors.New("validation key setup failed")

// parseJwt verifies the signature and validates the issuer (and the audience
// when given). The time-based claims (exp, nbf, iat) are checked against the
// injected clock as ownTokenLifetime says. With validateLifetime false they
// are not validated at all (the clock then has no effect); signature, issuer
// and audience still are. An empty validationKeys (nil or zero keys) and a
// failure to assemble the key set from validationKeys are wrapped with
// errValidationKeySetup; the empty check runs before the token is parsed.
func (v *TokenValidator) parseJwt(jwtString string, validationKeys []*models.SecurityKeyInfo, audience string, validateLifetime bool) (jwt.Token, error) {
	opts := make([]jwt.ParseOption, 0)
	opts = append(opts, jwt.WithValidate(true))
	opts = append(opts, jwt.WithClock(v.clock))
	if !validateLifetime {
		// Drops the built-in iat/exp/nbf validators only; validators added
		// through WithIssuer/WithAudience are kept.
		opts = append(opts, jwt.WithResetValidators(true))
	} else {
		opts = append(opts, ownTokenLifetime()...)
	}
	opts = append(opts, jwt.WithVerify(true))
	opts = append(opts, jwt.WithIssuer(v.issuerNameService.GetCurrent()))

	if len(validationKeys) == 0 {
		return nil, fmt.Errorf("%w: no validation keys", errValidationKeySetup)
	}

	set := jwk.NewSet()
	for _, key := range validationKeys {
		k, err := publickey.JWK(key)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errValidationKeySetup, err)
		}

		alg, ok := jwa.LookupSignatureAlgorithm(key.SigningAlgorithm)
		if !ok {
			return nil, fmt.Errorf("%w: invalid signing algorithm %q for validation key", errValidationKeySetup, key.SigningAlgorithm)
		}
		if err := k.Set(jwk.AlgorithmKey, alg); err != nil {
			return nil, fmt.Errorf("%w: %w", errValidationKeySetup, err)
		}
		if err := set.AddKey(k); err != nil {
			v.logger.Error("Key add key error", slog.String("error", err.Error()))
			return nil, fmt.Errorf("%w: %w", errValidationKeySetup, err)
		}
	}

	// Every key of the set is the server's own, so the signature decides alone:
	// a host may sign without a key id, or under one its validation keys do not
	// carry.
	opts = append(opts, jwt.WithKeySet(set, jws.WithRequireKid(false)))

	if audience != "" {
		opts = append(opts, jwt.WithAudience(audience))
	} else {
		// if no audience is specified, we make at least sure that it is an access token
		if v.options.AccessTokenJwtType != "" {
			jwsMsg, err := jws.Parse([]byte(jwtString))
			if err != nil {
				return nil, err
			}
			typ, ok := jwsMsg.Signatures()[0].ProtectedHeaders().Type()
			if !ok {
				return nil, errors.New("typ not found")
			}
			if typ != v.options.AccessTokenJwtType {
				return nil, errors.New("typ not match")
			}
		}
	}
	return jwt.Parse([]byte(jwtString), opts...)
}

// validateJwt returns an invalid result for a token that cannot be accepted
// and a non-nil error only for an infrastructure failure (a validation key
// setup failure or a client store failure).
func (v *TokenValidator) validateJwt(ctx context.Context, jwtString string, validationKeys []*models.SecurityKeyInfo, validateLifetime bool, audience string) (*validators_models.TokenValidationResult, error) {
	token, err := v.parseJwt(jwtString, validationKeys, audience, validateLifetime)
	if err != nil {
		if errors.Is(err, errValidationKeySetup) {
			v.logger.Error("JWT validation key setup error", slog.String("error", err.Error()))
			return nil, err
		} else if errors.Is(err, jwt.TokenExpiredError()) {
			v.logger.Info("JWT token validation expired error", slog.String("error", err.Error()))
			return v.invalid(wicket.ProtectedResourceErrorsExpiredToken), nil
		} else {
			v.logger.Info("JWT token validation error", slog.String("error", err.Error()))
			return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
		}
	}

	// 以下逻辑有较多改动

	// if access token contains an ID, log it
	// jwtId := token.JwtID()

	// load the client that belongs to the client_id claim
	var client *storage_models.Client
	var clientId any
	if err := token.Get(wicket.JwtClaimTypesClientId, &clientId); err == nil {
		cid, ok := clientId.(string)
		if !ok || cid == "" {
			v.logger.Info("No client id in token")
			return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
		}

		client, err = extensions.FindEnabledClientById(ctx, v.clients, cid)
		if err != nil && !extensions.IsClientRejected(err) {
			v.logger.Log(ctx, storeerr.Level(ctx, err), "Client store failed while loading client", slog.String("clientId", cid), storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
			return nil, err
		}
		if err != nil || client == nil {
			v.logger.Info("Client deleted or disabled", slog.String("clientId", cid))
			return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
		}
	}

	issuer, _ := token.Issuer()
	if issuer == "" {
		issuer = claimspkg.DefaultIssuer
	}

	resultClaims := make([]*claimspkg.Claim, 0)
	for _, k := range token.Keys() {
		var value any
		if err := token.Get(k, &value); err != nil {
			continue
		}
		if k == wicket.JwtClaimTypesScope {
			// check the scope format (array vs space delimited string)
			scopes, err := parseScopes(value)
			if err != nil {
				return v.invalid(err), nil
			}

			for _, scope := range scopes {
				resultClaims = append(resultClaims, &claimspkg.Claim{
					Type:           k,
					Value:          scope,
					Issuer:         issuer,
					OriginalIssuer: issuer,
				})
			}
		} else {
			// jwx surfaces registered temporal claims as time.Time; the claim
			// value must stay the numeric-date form the token carried
			// (RFC 7519 §2), so downstream responses serialize numbers.
			if instant, ok := value.(time.Time); ok {
				value = instant.Unix()
			}
			resultClaims = append(resultClaims, &claimspkg.Claim{
				Type:           k,
				Value:          value,
				Issuer:         issuer,
				OriginalIssuer: issuer,
			})
		}

	}

	result := validators_models.NewTokenValidationResult()
	result.Claims = resultClaims
	result.Client = client
	result.Jwt = jwtString

	return result, nil
}

func parseScope(s string) []string {
	if strings.Contains(s, " ") {
		return strings.Split(s, " ")
	}

	return []string{s}
}

func parseScopes(value any) ([]string, error) {
	results := make([]string, 0)
	switch value := value.(type) {
	case []any:
		scopes := value
		for _, scope := range scopes {
			scope, ok := scope.(string)
			if !ok {
				return nil, fmt.Errorf("invalid scope")
			}
			results = append(results, parseScope(scope)...)
		}
	case string:
		results = append(results, parseScope(value)...)
	default:
		return nil, fmt.Errorf("invalid scope")
	}

	return results, nil
}

func (v *TokenValidator) getClientIdFromJwt(token string) (string, error) {

	tk, err := jwt.Parse([]byte(token), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		v.logger.Info("Malformed JWT token", slog.String("error", err.Error()))
		return "", err

	}

	aud, _ := tk.Audience()
	clientId := utils.FirstOrDefault(aud)

	return clientId, nil
}

// validateReferenceAccessToken returns an invalid result for a token that
// cannot be accepted and a non-nil error only for a reference token store
// failure (any error other than storage.ErrNotFound) or a client store
// failure.
func (v *TokenValidator) validateReferenceAccessToken(ctx context.Context, tokenHandle string) (*validators_models.TokenValidationResult, error) {
	token, err := v.referenceTokenStore.GetReferenceToken(ctx, tokenHandle)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		v.logger.Log(ctx, storeerr.Level(ctx, err), "Reference token store failed while loading reference token", storeerr.Attr(err), storeerr.Elapsed(ctx))
		return nil, &referenceTokenReadError{cause: storeerr.Wrap("get reference token", err)}
	}
	if err != nil || token == nil {
		v.logger.Info("Invalid reference token")
		return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
	}

	if v.clock.Now().After(token.CreationTime.Add(time.Duration(token.Lifetime) * time.Second)) {
		v.logger.Info("Reference token expired")
		return v.invalid(wicket.ProtectedResourceErrorsExpiredToken), nil
	}

	// load the client that is defined in the token
	var client *storage_models.Client
	var clientErr error
	if token.ClientId != "" {
		client, clientErr = extensions.FindEnabledClientById(ctx, v.clients, token.ClientId)
		if clientErr != nil && !extensions.IsClientRejected(clientErr) {
			v.logger.Log(ctx, storeerr.Level(ctx, clientErr), "Client store failed while loading client", slog.String("clientId", token.ClientId), storeerr.ErrorAttr(clientErr), storeerr.Elapsed(ctx))
			return nil, clientErr
		}
	}

	if clientErr != nil || client == nil {
		v.logger.Info("Client deleted or disabled", slog.String("clientId", token.ClientId))
		return v.invalid(wicket.ProtectedResourceErrorsInvalidToken), nil
	}

	result := validators_models.NewTokenValidationResult()
	result.Client = client
	result.Claims = v.referenceTokenToClaims(token)

	return result, nil
}

func (v *TokenValidator) referenceTokenToClaims(token *storage_models.Token) []*claimspkg.Claim {
	claims := make([]*claimspkg.Claim, 0)
	claims = append(claims, &claimspkg.Claim{
		Type:  wicket.JwtClaimTypesIssuer,
		Value: token.Issuer,
	})

	claims = append(claims, &claimspkg.Claim{
		Type:  wicket.JwtClaimTypesNotBefore,
		Value: token.CreationTime.Unix(),
	})

	claims = append(claims, &claimspkg.Claim{
		Type:  wicket.JwtClaimTypesIssuedAt,
		Value: token.CreationTime.Unix(),
	})

	claims = append(claims, &claimspkg.Claim{
		Type:  wicket.JwtClaimTypesExpiration,
		Value: token.CreationTime.Add(time.Duration(token.Lifetime) * time.Second).Unix(),
	})

	for _, aud := range token.Audiences {
		claims = append(claims, &claimspkg.Claim{
			Type:  wicket.JwtClaimTypesAudience,
			Value: aud,
		})
	}
	claims = append(claims, token.Claims...)

	return claims
}

func (v *TokenValidator) invalid(err error) *validators_models.TokenValidationResult {
	result := validators_models.NewTokenValidationResult()
	result.Error = err
	return result
}
