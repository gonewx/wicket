// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/pushedauth"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// The base handler carries the validate→interaction→result pipeline shared by
// the front-channel authorize entry and the post-interaction callback. These
// tests drive that shared core directly so its precedence rules are pinned
// independent of either entry point's parameter gathering.

func newBaseHandler(
	validation *validators_models.AuthorizeRequestValidationResult,
	interaction *responses_models.InteractionResponse,
	response *responses_models.AuthorizeResponse,
	generatorErr error,
) authorizeBaseHandler {
	return authorizeBaseHandler{
		validator:   &fakeAuthorizeRequestValidator{result: validation},
		interaction: &fakeInteractionGenerator{response: interaction},
		generator:   &fakeAuthorizeResponseGenerator{response: response, err: generatorErr},
		session:     &fakeUserSession{},
	}
}

func TestAuthorizeBaseHandlerDispatchPrecedence(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		validation  func() *validators_models.AuthorizeRequestValidationResult
		interaction *responses_models.InteractionResponse
		response    *responses_models.AuthorizeResponse
		generator   error
		assert      func(t *testing.T, result endpointResult)
	}{
		"validation error precedes interaction": {
			validation: func() *validators_models.AuthorizeRequestValidationResult {
				return validators_models.NewAuthorizeRequestValidationResultWithErr(validRequest(), wicket.AuthorizeErrorsInvalidRequest, "")
			},
			interaction: &responses_models.InteractionResponse{IsLogin: true},
			assert: func(t *testing.T, result endpointResult) {
				authorizeResult, ok := result.(*results.AuthorizeResult)
				if !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult", result)
				}
				if authorizeResult.Response.Error == nil {
					t.Fatal("response error = nil, want validation error to win over interaction")
				}
			},
		},
		"interaction error precedes login and consent": {
			validation: func() *validators_models.AuthorizeRequestValidationResult {
				return validators_models.NewAuthorizeRequestValidationResult(validRequest())
			},
			interaction: &responses_models.InteractionResponse{
				Error:     wicket.AuthorizeErrorsLoginRequired,
				IsLogin:   true,
				IsConsent: true,
			},
			assert: func(t *testing.T, result endpointResult) {
				if _, ok := result.(*results.AuthorizeResult); !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult (interaction error wins)", result)
				}
			},
		},
		"login precedes consent": {
			validation: func() *validators_models.AuthorizeRequestValidationResult {
				return validators_models.NewAuthorizeRequestValidationResult(validRequest())
			},
			interaction: &responses_models.InteractionResponse{IsLogin: true, IsConsent: true},
			assert: func(t *testing.T, result endpointResult) {
				if _, ok := result.(*results.LoginPageResult); !ok {
					t.Fatalf("result = %T, want *results.LoginPageResult (login wins over consent)", result)
				}
			},
		},
		"generator error surfaces as error authorize result not process error": {
			validation: func() *validators_models.AuthorizeRequestValidationResult {
				return validators_models.NewAuthorizeRequestValidationResult(validRequest())
			},
			interaction: responses_models.NewInteractionResponse(),
			generator:   wicket.AuthorizeErrorsInvalidRequest,
			assert: func(t *testing.T, result endpointResult) {
				authorizeResult, ok := result.(*results.AuthorizeResult)
				if !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult", result)
				}
				if authorizeResult.Response.Error == nil {
					t.Fatal("response error = nil, want generator failure carried to the client via result")
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			base := newBaseHandler(tt.validation(), tt.interaction, tt.response, tt.generator)
			result, err := base.dispatch(context.Background(), tt.validation(), nil)
			if err != nil {
				t.Fatalf("dispatch returned process error %v, want nil (protocol errors travel via result)", err)
			}
			tt.assert(t, result)
		})
	}
}

// TestAuthorizeBaseHandlerErrorResultsCarryIssuer pins errorResult as the one
// place every protocol error is built: each error answering the client carries
// the issuer identification (RFC 9207 §2) of the validated request, whichever
// stage produced it; ToQueryValues alone decides whether iss is emitted.
func TestAuthorizeBaseHandlerErrorResultsCarryIssuer(t *testing.T) {
	t.Parallel()

	const issuer = "https://issuer.example"
	issuerRequest := func() *validators_models.ValidatedAuthorizeRequest {
		request := pushedRequest()
		request.IssuerName = issuer
		return request
	}

	for name, tt := range map[string]struct {
		validation   *validators_models.AuthorizeRequestValidationResult
		interaction  *responses_models.InteractionResponse
		generatorErr error
		consumeErr   error
		wantErr      error
		wantClient   bool
		wantIssuer   string
	}{
		"validation error": {
			validation: validators_models.NewAuthorizeRequestValidationResultWithErr(issuerRequest(), wicket.AuthorizeErrorsInvalidRequest, ""),
			wantErr:    wicket.AuthorizeErrorsInvalidRequest,
			wantIssuer: issuer,
		},
		"interaction access_denied": {
			validation:  validators_models.NewAuthorizeRequestValidationResult(issuerRequest()),
			interaction: &responses_models.InteractionResponse{Error: wicket.AuthorizeErrorsAccessDenied},
			wantErr:     wicket.AuthorizeErrorsAccessDenied,
			wantIssuer:  issuer,
		},
		"interaction login_required": {
			validation:  validators_models.NewAuthorizeRequestValidationResult(issuerRequest()),
			interaction: &responses_models.InteractionResponse{Error: wicket.AuthorizeErrorsLoginRequired},
			wantErr:     wicket.AuthorizeErrorsLoginRequired,
			wantIssuer:  issuer,
		},
		"interaction consent_required": {
			validation:  validators_models.NewAuthorizeRequestValidationResult(issuerRequest()),
			interaction: &responses_models.InteractionResponse{Error: wicket.AuthorizeErrorsConsentRequired},
			wantErr:     wicket.AuthorizeErrorsConsentRequired,
			wantIssuer:  issuer,
		},
		"interaction unmet_authentication_requirements answers the client": {
			validation:  validators_models.NewAuthorizeRequestValidationResult(issuerRequest()),
			interaction: &responses_models.InteractionResponse{Error: wicket.AuthorizeErrorsUnmetAuthenticationRequirements},
			wantErr:     wicket.AuthorizeErrorsUnmetAuthenticationRequirements,
			wantClient:  true,
			wantIssuer:  issuer,
		},
		"generator error": {
			validation:   validators_models.NewAuthorizeRequestValidationResult(issuerRequest()),
			generatorErr: wicket.AuthorizeErrorsServerError,
			wantErr:      wicket.AuthorizeErrorsServerError,
			wantIssuer:   issuer,
		},
		"pushed request refused before issue": {
			validation: validators_models.NewAuthorizeRequestValidationResult(issuerRequest()),
			consumeErr: pushedauth.ErrRequestUriConsumed,
			wantErr:    wicket.AuthorizeErrorsInvalidRequest,
			wantIssuer: issuer,
		},
		"validation error without a request has no issuer": {
			validation: validators_models.NewAuthorizeRequestValidationResultWithErr(nil, wicket.AuthorizeErrorsInvalidRequest, ""),
			wantErr:    wicket.AuthorizeErrorsInvalidRequest,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			interaction := tt.interaction
			if interaction == nil {
				interaction = responses_models.NewInteractionResponse()
			}
			base := authorizeBaseHandler{
				interaction: &fakeInteractionGenerator{response: interaction},
				generator:   &countingGenerator{response: responses_models.NewAuthorizeResponse(), err: tt.generatorErr},
				session:     &fakeUserSession{},
				pushed:      &recordingConsumer{err: tt.consumeErr},
			}
			result, err := base.dispatch(context.Background(), tt.validation, nil)
			if err != nil {
				t.Fatalf("dispatch returned process error %v, want nil", err)
			}

			var response *responses_models.AuthorizeResponse
			if tt.wantClient {
				clientResult, ok := result.(*results.AuthorizeClientErrorResult)
				if !ok {
					t.Fatalf("result = %T, want *results.AuthorizeClientErrorResult", result)
				}
				response = clientResult.Response
			} else {
				authorizeResult, ok := result.(*results.AuthorizeResult)
				if !ok {
					t.Fatalf("result = %T, want *results.AuthorizeResult", result)
				}
				response = authorizeResult.Response
			}
			if !errors.Is(response.Error, tt.wantErr) {
				t.Fatalf("response error = %v, want %v", response.Error, tt.wantErr)
			}
			if response.Issuer != tt.wantIssuer {
				t.Fatalf("response issuer = %q, want %q", response.Issuer, tt.wantIssuer)
			}
		})
	}
}
