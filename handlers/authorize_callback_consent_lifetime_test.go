// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/models/messages"
	responses_models "github.com/gonewx/wicket/responses/models"
	test_common "github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// consentRequiringInteraction asks for consent until an answer is supplied,
// so a result tells whether the callback applied an answer.
type consentRequiringInteraction struct {
	fakeInteractionGenerator
	answers []*messages.ConsentResponse
}

func (g *consentRequiringInteraction) Handle(ctx context.Context, req *validators_models.ValidatedAuthorizeRequest, consent *messages.ConsentResponse) *responses_models.InteractionResponse {
	g.answers = append(g.answers, consent)
	if consent == nil {
		return &responses_models.InteractionResponse{IsConsent: true}
	}
	return responses_models.NewInteractionResponse()
}

var consentLifetimeEpoch = time.Unix(1_800_000_000, 0)

func newLifetimeCallbackHandler(
	subject *claims.ClaimsPrincipal,
	interaction *consentRequiringInteraction,
	store *fakeConsentMessageStore,
	lifetime time.Duration,
	validation *validators_models.AuthorizeRequestValidationResult,
) *AuthorizeCallbackHandler {
	options := config_options.NewWicketOptions()
	options.UserInteraction.ConsentAnswerLifetime = lifetime
	if validation == nil {
		validation = validators_models.NewAuthorizeRequestValidationResult(validRequest())
	}
	return NewAuthorizeCallbackHandlerWithOptions(
		&fakeAuthorizeRequestValidator{result: validation},
		interaction,
		&fakeAuthorizeResponseGenerator{response: responses_models.NewAuthorizeResponse()},
		&fakeUserSession{user: subject},
		store,
		nil,
		options,
		nil,
	)
}

func consentAnswerCreatedAt(created int64) *messages.Message[*messages.ConsentResponse] {
	message := grantedConsentMessage()
	message.Created = created
	return message
}

func TestAuthorizeCallbackHandlerConsentAnswerLifetime(t *testing.T) {
	t.Parallel()

	const (
		applied = "applied"
		ignored = "ignored"
		invalid = "invalid_request"
	)
	created := consentLifetimeEpoch.Unix()
	for name, tt := range map[string]struct {
		lifetime time.Duration
		message  *messages.Message[*messages.ConsentResponse]
		now      time.Time
		noClock  bool
		want     string
	}{
		"no lifetime keeps an old answer": {
			message: consentAnswerCreatedAt(created),
			now:     consentLifetimeEpoch.Add(24 * time.Hour),
			want:    applied,
		},
		"within the lifetime": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(created),
			now:      consentLifetimeEpoch.Add(59 * time.Second),
			want:     applied,
		},
		"at the lifetime boundary": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(created),
			now:      consentLifetimeEpoch.Add(60 * time.Second),
			want:     ignored,
		},
		"past the lifetime": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(created),
			now:      consentLifetimeEpoch.Add(61 * time.Second),
			want:     ignored,
		},
		"expired without an answer": {
			lifetime: time.Minute,
			message:  &messages.Message[*messages.ConsentResponse]{Created: created},
			now:      consentLifetimeEpoch.Add(61 * time.Second),
			want:     ignored,
		},
		"unstamped answer": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(0),
			now:      consentLifetimeEpoch,
			want:     ignored,
		},
		"answer from the future": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(created + 3600),
			now:      consentLifetimeEpoch,
			want:     applied,
		},
		"no clock uses the system time": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(time.Now().Add(-2 * time.Minute).Unix()),
			noClock:  true,
			want:     ignored,
		},
		"no clock keeps a fresh answer": {
			lifetime: time.Minute,
			message:  consentAnswerCreatedAt(time.Now().Unix()),
			noClock:  true,
			want:     applied,
		},
		"live message without an answer": {
			lifetime: time.Minute,
			message:  &messages.Message[*messages.ConsentResponse]{Created: created},
			now:      consentLifetimeEpoch.Add(time.Second),
			want:     invalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			subject := callbackSubject(t)
			req, values := callbackRequest()
			store := newFakeConsentMessageStore()
			_ = store.Write(context.Background(), consentRequestKey(subject, values), tt.message)
			interaction := &consentRequiringInteraction{}

			handler := newLifetimeCallbackHandler(subject, interaction, store, tt.lifetime, nil)
			if !tt.noClock {
				clock := test_common.NewMockSystemClock()
				clock.SetNow(tt.now)
				handler.SetClock(clock)
			}
			result, err := handler.result(req)
			if err != nil {
				t.Fatalf("result: %v", err)
			}
			if len(store.entries) != 0 {
				t.Fatalf("consent store entries = %d, want 0 (deleted)", len(store.entries))
			}

			switch tt.want {
			case applied:
				authorizeResult, ok := result.(*results.AuthorizeResult)
				if !ok || authorizeResult.Response.Error != nil {
					t.Fatalf("result = %#v, want a successful authorize result", result)
				}
				if len(interaction.answers) != 1 || interaction.answers[0] == nil {
					t.Fatalf("interaction answers = %v, want the stored answer", interaction.answers)
				}
			case ignored:
				if _, ok := result.(*results.ConsentPageResult); !ok {
					t.Fatalf("result = %T, want *results.ConsentPageResult", result)
				}
				if len(interaction.answers) != 1 || interaction.answers[0] != nil {
					t.Fatalf("interaction answers = %v, want one nil answer", interaction.answers)
				}
			case invalid:
				authorizeResult, ok := result.(*results.AuthorizeResult)
				if !ok || authorizeResult.Response.Error != wicket.AuthorizeErrorsInvalidRequest {
					t.Fatalf("result = %#v, want an invalid_request authorize result", result)
				}
				if len(interaction.answers) != 0 {
					t.Fatalf("interaction answers = %v, want no dispatch", interaction.answers)
				}
			}
		})
	}
}

// A server-side validation failure keeps even an expired consent answer, as
// it keeps any answer, for a retry of the same callback.
func TestAuthorizeCallbackHandlerValidationFailureKeepsExpiredAnswer(t *testing.T) {
	t.Parallel()

	subject := callbackSubject(t)
	req, values := callbackRequest()
	store := newFakeConsentMessageStore()
	_ = store.Write(context.Background(), consentRequestKey(subject, values), consentAnswerCreatedAt(consentLifetimeEpoch.Unix()))

	validation := validators_models.NewAuthorizeRequestValidationResultWithErr(validRequest(), wicket.AuthorizeErrorsServerError, "")
	handler := newLifetimeCallbackHandler(subject, &consentRequiringInteraction{}, store, time.Minute, validation)
	clock := test_common.NewMockSystemClock()
	clock.SetNow(consentLifetimeEpoch.Add(time.Hour))
	handler.SetClock(clock)

	if result, err := handler.result(req); err == nil {
		t.Fatalf("result = %T, nil; want an error", result)
	}
	if len(store.entries) != 1 {
		t.Fatalf("consent store entries = %d, want 1 (kept)", len(store.entries))
	}
}

// A handler without options never expires an answer.
func TestAuthorizeCallbackHandlerWithoutOptionsKeepsOldAnswer(t *testing.T) {
	t.Parallel()

	subject := callbackSubject(t)
	req, values := callbackRequest()
	store := newFakeConsentMessageStore()
	_ = store.Write(context.Background(), consentRequestKey(subject, values), consentAnswerCreatedAt(0))

	interaction := &consentRequiringInteraction{}
	handler := newCallbackHandler(subject, nil, store)
	handler.base.interaction = interaction
	result, err := handler.result(req)
	if err != nil {
		t.Fatalf("result: %v", err)
	}
	if _, ok := result.(*results.AuthorizeResult); !ok || len(interaction.answers) != 1 || interaction.answers[0] == nil {
		t.Fatalf("result = %T, answers = %v; want the answer applied", result, interaction.answers)
	}
}
