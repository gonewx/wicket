// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"errors"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models/messages"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func serverErrorValidation() *validators_models.AuthorizeRequestValidationResult {
	return validators_models.NewAuthorizeRequestValidationResultWithErr(pushedRequest(), wicket.AuthorizeErrorsServerError, "")
}

// A validation result failing on server infrastructure is a Process error:
// no protocol result, no consumption of the pushed request.
func TestAuthorizeDispatchValidationServerErrorIsProcessError(t *testing.T) {
	t.Parallel()

	generator := &countingGenerator{response: responses_models.NewAuthorizeResponse()}
	consumer := &recordingConsumer{}
	base := authorizeBaseHandler{
		interaction: &fakeInteractionGenerator{response: responses_models.NewInteractionResponse()},
		generator:   generator,
		session:     &fakeUserSession{},
		pushed:      consumer,
	}
	result, err := base.dispatch(context.Background(), serverErrorValidation(), nil)
	if err == nil {
		t.Fatalf("dispatch = %T, nil; want a process error", result)
	}
	if result != nil {
		t.Fatalf("result = %T, want nil", result)
	}
	if !errors.Is(err, wicket.AuthorizeErrorsServerError) {
		t.Fatalf("error = %v, want server_error", err)
	}
	if len(consumer.calls) != 0 {
		t.Fatalf("consumed %v, want none", consumer.calls)
	}
	if generator.calls != 0 {
		t.Fatalf("generator called %d times, want 0", generator.calls)
	}
}

func TestValidationFailureOnlyForServerError(t *testing.T) {
	t.Parallel()

	if err := validationFailure(nil); err != nil {
		t.Fatalf("nil validation = %v", err)
	}
	if err := validationFailure(validators_models.NewAuthorizeRequestValidationResult(validRequest())); err != nil {
		t.Fatalf("valid = %v", err)
	}
	rejected := validators_models.NewAuthorizeRequestValidationResultWithErr(validRequest(), wicket.AuthorizeErrorsUnauthorizedClient, "Unknown client or client not enabled")
	if err := validationFailure(rejected); err != nil {
		t.Fatalf("unauthorized_client = %v", err)
	}
	err := validationFailure(serverErrorValidation())
	if err == nil || err.Error() != "authorize request validation failed: server_error" {
		t.Fatalf("server_error = %v", err)
	}
}

// The callback answers a server-side validation failure before it looks at
// the consent answer: the answer, empty or not, is kept and nothing is
// consumed.
func TestAuthorizeCallbackHandlerValidationServerErrorKeepsConsent(t *testing.T) {
	t.Parallel()

	for name, message := range map[string]*messages.Message[*messages.ConsentResponse]{
		"empty consent answer":   {},
		"granted consent answer": grantedConsentMessage(),
		"no consent answer":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := callbackSubject(t)
			req, values := callbackRequest()
			store := newFakeConsentMessageStore()
			if message != nil {
				_ = store.Write(context.Background(), consentRequestKey(subject, values), message)
			}

			handler := newCallbackHandler(subject, responses_models.NewInteractionResponse(), store)
			handler.base.validator = &fakeAuthorizeRequestValidator{result: serverErrorValidation()}
			consumer := &recordingConsumer{}
			handler.SetPushedAuthorizationConsumer(consumer)

			result, err := handler.result(req)
			if err == nil {
				t.Fatalf("result = %T, nil; want an error", result)
			}
			if !errors.Is(err, wicket.AuthorizeErrorsServerError) {
				t.Fatalf("error = %v, want server_error", err)
			}
			if len(consumer.calls) != 0 {
				t.Fatalf("consumed %v, want none", consumer.calls)
			}
			wantEntries := 0
			if message != nil {
				wantEntries = 1
			}
			if len(store.entries) != wantEntries {
				t.Fatalf("consent entries = %d, want %d", len(store.entries), wantEntries)
			}
		})
	}
}
