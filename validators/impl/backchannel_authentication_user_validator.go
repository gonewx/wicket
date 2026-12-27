// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/storeerr"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// Reasons for which the default user validator refuses a hint, as logged.
const (
	hintTypeNotSupported      = "hint_type_not_supported"
	idTokenHintNotValid       = "id_token_hint_not_valid"
	idTokenHintWithoutSubject = "id_token_hint_without_subject"
	hintedUserNotActive       = "user_not_active"
)

// BackchannelAuthenticationUserValidator is the user validator of a host that
// sets none. It accepts an id_token_hint that is an identity token of this
// server for the requesting client and names the user of that token. The
// token may have expired: OpenID Connect CIBA Core 1.0, section 14, asks for
// that, and how old it may be follows from how long the key that signed it
// stays published. The other two hints mean nothing to wicket and are refused.
//
// The user has to be active (ProfileService.IsActive). Every refusal of a hint
// is unknown_user_id, whatever the reason; the reason is logged, the hint is
// not. A failure of the server is reported as wicket.AuthorizeErrorsServerError.
type BackchannelAuthenticationUserValidator struct {
	tokens             validators.TokenValidator
	profile            services.ProfileService
	loginHintAsSubject bool
	logger             *slog.Logger
}

var _ validators.BackchannelAuthenticationUserValidator = (*BackchannelAuthenticationUserValidator)(nil)

// NewBackchannelAuthenticationUserValidator builds the default user validator.
// loginHintAsSubject has it take the login_hint for the subject, unverified,
// which only suits a transition; see di.ServerConfig.AllowLoginHintAsSubject.
// Without profile the validator accepts no hint, and without tokens no
// id_token_hint. A nil logger records nothing.
func NewBackchannelAuthenticationUserValidator(
	tokens validators.TokenValidator,
	profile services.ProfileService,
	loginHintAsSubject bool,
	logger *slog.Logger,
) *BackchannelAuthenticationUserValidator {
	return &BackchannelAuthenticationUserValidator{
		tokens:             tokens,
		profile:            profile,
		loginHintAsSubject: loginHintAsSubject,
		logger:             logger,
	}
}

func (v *BackchannelAuthenticationUserValidator) Validate(ctx context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	if validation == nil || validation.Client == nil || validation.Client.ClientId == "" {
		return wicket.TokenErrorsInvalidRequest
	}
	given := 0
	for _, hint := range []string{validation.LoginHint, validation.LoginHintToken, validation.IdTokenHint} {
		if hint != "" {
			given++
		}
	}
	if given != 1 {
		return wicket.TokenErrorsInvalidRequest
	}

	var subjectId string
	switch {
	case validation.IdTokenHint != "":
		subject, reason, err := identityTokenSubject(ctx, v.tokens, validation.IdTokenHint, validation.Client.ClientId)
		if err != nil {
			return err
		}
		if reason != "" {
			return v.refuse(validation, reason)
		}
		subjectId = subject
	case validation.LoginHint != "" && v.loginHintAsSubject:
		subjectId = validation.LoginHint
	default:
		return v.refuse(validation, hintTypeNotSupported)
	}

	if v.profile == nil {
		return fmt.Errorf("validate the hinted user: no profile service: %w", wicket.AuthorizeErrorsServerError)
	}
	subject := claims.NewClaimsPrincipal(
		claims.WithClaimsPrincipalIdentity(
			claims.NewClaimsIdentity(
				claims.WithAuthenticationType(wicket.WicketAuthenticationType),
				claims.WithClaims([]*claims.Claim{
					claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subjectId)),
				}),
			),
		),
	)
	active := models_contexts.NewIsActiveContext(subject, validation.Client, wicket.ProfileIsActiveCallersBackchannelAuthenticationValidation)
	v.profile.IsActive(active)
	if !active.IsActive {
		return v.refuse(validation, hintedUserNotActive)
	}
	validation.Subject = subject
	return nil
}

// identityTokenSubject returns the subject of token if it is an identity token
// of this server for clientId, or the reason why it is not. An error is a
// failure of the server.
func identityTokenSubject(ctx context.Context, tokens validators.TokenValidator, token, clientId string) (subjectId, reason string, err error) {
	if tokens == nil {
		return "", "", fmt.Errorf("validate id_token_hint: no token validator: %w", wicket.AuthorizeErrorsServerError)
	}
	result, err := tokens.ValidateIdentityToken(ctx, token, clientId, false)
	if err != nil {
		return "", "", errors.Join(wicket.AuthorizeErrorsServerError, storeerr.Wrap("validate id_token_hint", err))
	}
	if result == nil || result.Error != nil || !hasIdentityTokenShape(token) {
		return "", idTokenHintNotValid, nil
	}
	for _, claim := range result.Claims {
		if claim == nil || claim.Type != wicket.JwtClaimTypesSubject {
			continue
		}
		if subjectId, ok := claim.Value.(string); ok && subjectId != "" {
			return subjectId, "", nil
		}
	}
	return "", idTokenHintWithoutSubject, nil
}

// refuse logs why the hint of validation is refused, without the hint. Anybody
// can send one in the name of a client that needs no secret, so that is only
// information.
func (v *BackchannelAuthenticationUserValidator) refuse(validation *validators_models.BackchannelAuthenticationUserValidationContext, reason string) error {
	if v.logger != nil {
		level := slog.LevelInfo
		if validation.Client.RequireClientSecret {
			level = slog.LevelWarn
		}
		v.logger.Log(context.Background(), level, "Backchannel authentication hint refused",
			slog.String("clientId", validation.Client.ClientId), slog.String("reason", reason))
	}
	return wicket.BackchannelAuthenticationErrorsUnknownUserId
}

// hasIdentityTokenShape tells an identity token from the other JWTs this
// server signs and may address to a client, given a token whose signature was
// verified. The validation of identity tokens looks at neither point:
//
//   - Logout tokens, access tokens and introspection responses name their kind
//     in the typ header; an identity token has none or JWT.
//   - Access tokens always carry client_id. A host may have them typed JWT or
//     not at all, and a hint may be older than the present options, so the
//     options cannot tell.
func hasIdentityTokenShape(token string) bool {
	segments := strings.Split(token, ".")
	if len(segments) != 3 {
		return false
	}
	var header, payload map[string]any
	if !decodeSegment(segments[0], &header) || !decodeSegment(segments[1], &payload) {
		return false
	}
	if kind, present := header["typ"]; present {
		if name, ok := kind.(string); !ok || !strings.EqualFold(name, "JWT") {
			return false
		}
	}
	_, carried := payload[wicket.JwtClaimTypesClientId]
	return !carried
}

func decodeSegment(segment string, into *map[string]any) bool {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	return err == nil && json.Unmarshal(raw, into) == nil
}
