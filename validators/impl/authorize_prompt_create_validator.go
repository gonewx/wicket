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
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// promptCreateNotSupported is the error description of a create prompt
// received while no account creation page is configured.
const promptCreateNotSupported = "prompt value create is not supported"

// AuthorizePromptCreateValidator decorates an authorize request validator so
// that the create prompt value is understood and values the server does not
// know are ignored one by one. The wrapped validator ignores a whole prompt
// list that holds a value it does not know, or more than one space between
// two values; the decorator settles such a list:
//
//   - while account creation is not offered, a create prompt is refused with
//     invalid_request;
//   - none together with any other value, known or not, is refused with
//     invalid_request;
//   - otherwise the known values are recorded and the effective prompt modes
//     are recomputed.
//
// Other lists are left as the wrapped validator settled them. So is a
// suppressed_prompt list with an unknown value other than create: the server
// writes that parameter itself. An error result of the wrapped validator is
// returned unchanged.
//
// A request that has a parameter only outside its request object, while the
// request object gives it as null or as an empty array, is refused with
// invalid_request_object.
type AuthorizePromptCreateValidator struct {
	inner           validators.AuthorizeRequestValidator
	accountCreation bool
	logger          *slog.Logger
}

// NewAuthorizePromptCreateValidator wraps inner. accountCreation says whether
// the assembly offers an account creation page for the create prompt.
func NewAuthorizePromptCreateValidator(inner validators.AuthorizeRequestValidator, accountCreation bool) *AuthorizePromptCreateValidator {
	return &AuthorizePromptCreateValidator{inner: inner, accountCreation: accountCreation}
}

// SetLogger sets the logger that records which parameter made a request object
// refused. Without one nothing is recorded.
func (v *AuthorizePromptCreateValidator) SetLogger(logger *slog.Logger) {
	v.logger = logger
}

// Inner returns the wrapped validator.
func (v *AuthorizePromptCreateValidator) Inner() validators.AuthorizeRequestValidator {
	return v.inner
}

// AccountCreation reports whether the create prompt is accepted.
func (v *AuthorizePromptCreateValidator) AccountCreation() bool {
	return v.accountCreation
}

func (v *AuthorizePromptCreateValidator) Validate(ctx context.Context, values url.Values, subject *claims.ClaimsPrincipal, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	result := v.inner.Validate(ctx, values, subject, phase)
	if result == nil || result.ValidationResult == nil || result.Error != nil || result.ValidatedRequest == nil {
		return result
	}
	request := result.ValidatedRequest
	parameters := validatedParameters(request)
	if name, found := unsetParameterFromOutside(request, parameters); found {
		if v.logger != nil {
			v.logger.Warn("Authorization request refused, its request object gives a parameter as null or as an empty array and the parameter is also given outside it",
				slog.String("clientId", request.ClientId), slog.String("parameter", loggableParameterName(name)))
		}
		return validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsInvalidRequestObject, "Invalid JWT request")
	}

	changed := false
	if received, known, ok := unsettledPromptList(parameters.Get(wicket.AuthorizeRequestPrompt)); ok {
		if !v.accountCreation && slices.Contains(known, wicket.PromptModesCreate) {
			return validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsInvalidRequest, promptCreateNotSupported)
		}
		if invalidNoneCombination(received) {
			return validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsInvalidRequest, "Invalid prompt")
		}
		if !slices.Equal(request.OriginalPromptModes, known) {
			request.OriginalPromptModes = known
			changed = true
		}
	}
	if prompts, ok := createPromptList(parameters.Get(wicket.SuppressedPrompt)); ok {
		if invalidNoneCombination(prompts) {
			return validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsInvalidRequest, "Invalid prompt")
		}
		request.SuppressedPromptModes = prompts
		changed = true
	}
	if changed {
		request.PromptModes = utils.Except(request.OriginalPromptModes, request.SuppressedPromptModes)
	}
	return result
}

// validatedParameters returns the parameters the wrapped validator settled
// the prompt lists from: the pushed parameters of a request resolved from a
// pushed authorization request, whose Raw then holds only the handle, and
// Raw otherwise.
func validatedParameters(request *validators_models.ValidatedAuthorizeRequest) url.Values {
	if request.PushedRequestUri != "" && request.PushedParameters != nil {
		return request.PushedParameters
	}
	return request.Raw
}

// unsettledPromptList splits a space separated prompt list the wrapped
// validator ignored into the values received and, of these, the ones the
// server knows. ok is false for a list without values and for one the wrapped
// validator settled itself.
func unsettledPromptList(raw string) (received, known []string, ok bool) {
	for _, prompt := range strings.Split(raw, " ") {
		if prompt == "" {
			ok = true
			continue
		}
		received = append(received, prompt)
		if slices.Contains(wicket.SupportedPromptModes, prompt) {
			known = append(known, prompt)
			continue
		}
		ok = true
		if prompt == wicket.PromptModesCreate {
			known = append(known, prompt)
		}
	}
	return received, known, ok && len(received) > 0
}

// createPromptList splits a space separated prompt list and reports whether
// it holds create and otherwise only known prompt values.
func createPromptList(raw string) ([]string, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, false
	}
	prompts := strings.Split(raw, " ")
	if !slices.Contains(prompts, wicket.PromptModesCreate) {
		return nil, false
	}
	for _, prompt := range prompts {
		if prompt != wicket.PromptModesCreate && !slices.Contains(wicket.SupportedPromptModes, prompt) {
			return nil, false
		}
	}
	return prompts, true
}

func invalidNoneCombination(prompts []string) bool {
	return slices.Contains(prompts, wicket.PromptModesNone) && len(prompts) > 1
}
