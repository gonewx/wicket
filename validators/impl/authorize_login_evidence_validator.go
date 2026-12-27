// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"log/slog"
	"net/url"
	"slices"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/loginreceipt"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// noValidationKeySource is the reason, as logged, for which a server that
// cannot have issued a verifiable identity token refuses an id_token_hint.
const noValidationKeySource = "no_validation_key_source"

// AuthorizeLoginEvidenceValidator decorates an authorize request validator with
// what the interaction stage needs to tell whether the user logged in:
//
//   - The receipt a request returns from an interaction with is read and
//     recorded. Without a valid one, suppressed_prompt proves nothing: only
//     create is kept of it, which says that the account creation page was
//     shown. On entry and on a push both parameters are dropped, and in a
//     request object they are refused with invalid_request_object.
//   - The id_token_hint is validated and its subject recorded. A hint that is
//     not a valid identity token of this server for the client is refused with
//     login_required; one that has expired is valid. See also
//     ServeWithoutValidationKeySource.
//
// A failure of the server, such as keys that cannot be read, is reported as
// server_error. The interaction stage acts on the record once
// AuthorizeInteractionResponseGenerator.RecordLoginEntry was called with the
// same keys. It has to be the outermost decorator.
type AuthorizeLoginEvidenceValidator struct {
	inner    validators.AuthorizeRequestValidator
	keys     services.KeyMaterialService
	receipts *loginreceipt.Receipts
	tokens   validators.TokenValidator
	clock    services.SystemClock
	issuer   services.IssuerNameService
	options  *config_options.WicketOptions
	logger   *slog.Logger

	// noKeySource: see ServeWithoutValidationKeySource.
	noKeySource bool
}

// NewAuthorizeLoginEvidenceValidator wraps inner. Receipts are verified with
// the validation keys of keys or, when processKey is not empty, with that key
// alone; see AuthorizeInteractionResponseGenerator.RecordLoginEntry.
func NewAuthorizeLoginEvidenceValidator(
	inner validators.AuthorizeRequestValidator,
	keys services.KeyMaterialService,
	processKey []byte,
	tokens validators.TokenValidator,
	clock services.SystemClock,
	issuer services.IssuerNameService,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *AuthorizeLoginEvidenceValidator {
	return &AuthorizeLoginEvidenceValidator{
		inner:    inner,
		keys:     keys,
		receipts: loginreceipt.New(keys, processKey),
		tokens:   tokens,
		clock:    clock,
		issuer:   issuer,
		options:  options,
		logger:   logger,
	}
}

// ServeWithoutValidationKeySource declares that the server was assembled
// without any source of keys, so that it has issued no identity token that it
// could verify. An id_token_hint is then refused with login_required
// while there are no keys. Without this call missing keys are a fault of the
// server, reported as server_error; keys that cannot be read always are.
func (v *AuthorizeLoginEvidenceValidator) ServeWithoutValidationKeySource() {
	v.noKeySource = true
}

// Inner returns the wrapped validator.
func (v *AuthorizeLoginEvidenceValidator) Inner() validators.AuthorizeRequestValidator {
	return v.inner
}

func (v *AuthorizeLoginEvidenceValidator) Validate(ctx context.Context, values url.Values, subject *claims.ClaimsPrincipal, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	var evidence validators_models.AuthorizeRequestLoginEvidence
	if phase == validators.AuthorizeRequestPhaseInteractionReturn {
		content, state, err := v.receipts.Read(ctx, v.issuer.GetCurrent(), values, v.clock.Now())
		if err != nil {
			v.logger.Log(ctx, storeerr.Level(ctx, err), "Login receipt cannot be verified", storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
			return validators_models.NewAuthorizeRequestValidationResultWithErr(nil, wicket.AuthorizeErrorsServerError, "")
		}
		evidence.LoginReceiptState = state
		evidence.LoginReceipts = slices.Clone(values[loginreceipt.Parameter])
		evidence.LoginRequestedAt = content.IssuedAt
		evidence.PreviousAuthenticationTime = content.PreviousAuthenticationTime
		evidence.LoginRequestedBy = content.User
	}

	trusted := cloneValues(values)
	delete(trusted, loginreceipt.Parameter)
	if evidence.LoginReceiptState != loginreceipt.StateValid {
		dropSuppressedPrompts(trusted, phase == validators.AuthorizeRequestPhaseInteractionReturn)
	}

	result := v.inner.Validate(ctx, trusted, subject, phase)
	if result == nil || result.ValidationResult == nil || result.ValidatedRequest == nil {
		return result
	}
	request := result.ValidatedRequest
	if phase != validators.AuthorizeRequestPhasePush {
		// The consent page and the callback find the answer of the user by
		// these parameters, so they have to be the ones received.
		request.OriginalParameters = cloneValues(values)
	}
	if result.Error != nil {
		return result
	}
	if namesReturnParameter(request.RequestObjectValues) {
		return validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsInvalidRequestObject, "Invalid JWT request")
	}

	if phase != validators.AuthorizeRequestPhasePush {
		hinted, refused := v.hintedSubject(ctx, request)
		if refused != nil {
			return refused
		}
		evidence.HintedSubjectId = hinted
	}
	request.AuthorizeRequestLoginEvidence = evidence
	return result
}

// hintedSubject returns the subject of the id_token_hint of request, "" when
// it has none, or the result that refuses the request.
func (v *AuthorizeLoginEvidenceValidator) hintedSubject(ctx context.Context, request *validators_models.ValidatedAuthorizeRequest) (string, *validators_models.AuthorizeRequestValidationResult) {
	hint := validatedParameters(request).Get(wicket.AuthorizeRequestIdTokenHint)
	if hint == "" {
		return "", nil
	}
	reason := idTokenHintNotValid
	if len(hint) <= v.options.InputLengthRestrictions.IdTokenHint {
		subject, refused, err := v.identityTokenSubject(ctx, hint, request.ClientId)
		if err != nil {
			v.logger.Log(ctx, storeerr.Level(ctx, err), "id_token_hint cannot be validated",
				slog.String("clientId", request.ClientId), storeerr.ErrorAttr(err), storeerr.Elapsed(ctx))
			return "", validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsServerError, "")
		}
		if refused == "" {
			return subject, nil
		}
		reason = refused
	}
	// Anybody can send a hint that is not valid. One that is valid but names
	// nobody, or a server without keys, is a matter of the configuration.
	level := slog.LevelWarn
	if reason == idTokenHintNotValid {
		level = slog.LevelInfo
	}
	v.logger.Log(ctx, level, "Authorization request refused, its id_token_hint is not valid",
		slog.String("clientId", request.ClientId), slog.String("reason", reason))
	return "", validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsLoginRequired, "id_token_hint is not valid")
}

// identityTokenSubject is the function of the same name, for a server that may
// have no source of validation keys.
func (v *AuthorizeLoginEvidenceValidator) identityTokenSubject(ctx context.Context, hint, clientId string) (subjectId, reason string, err error) {
	if v.noKeySource {
		keys, err := v.keys.GetValidationKeys(ctx)
		if err != nil {
			return "", "", storeerr.Wrap("read validation keys", err)
		}
		if len(keys) == 0 {
			return "", noValidationKeySource, nil
		}
	}
	return identityTokenSubject(ctx, v.tokens, hint, clientId)
}

// dropSuppressedPrompts removes suppressed_prompt from values, except for the
// value create when keepCreate is set.
func dropSuppressedPrompts(values url.Values, keepCreate bool) {
	created := keepCreate && slices.ContainsFunc(values[wicket.SuppressedPrompt], func(entry string) bool {
		return slices.Contains(strings.Fields(entry), wicket.PromptModesCreate)
	})
	delete(values, wicket.SuppressedPrompt)
	if created {
		values.Set(wicket.SuppressedPrompt, wicket.PromptModesCreate)
	}
}

// namesReturnParameter reports whether a request object holds a parameter that
// only the server writes, into the URL a request returns with.
func namesReturnParameter(payload []*claims.Claim) bool {
	return slices.ContainsFunc(payload, func(claim *claims.Claim) bool {
		return claim != nil && (claim.Type == wicket.SuppressedPrompt || claim.Type == loginreceipt.Parameter)
	})
}
