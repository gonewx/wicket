// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/pushedauth"
	responses_models "github.com/gonewx/wicket/responses/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// A refusal the client never learns the reason of is logged once. What is no
// refusal, or is logged elsewhere, is not.
func TestRefusedAuthorizationRequestIsLogged(t *testing.T) {
	t.Parallel()

	const refusal = `level=INFO msg="authorization request refused" `
	refused := func(request *validators_models.ValidatedAuthorizeRequest, err error) *validators_models.AuthorizeRequestValidationResult {
		return validators_models.NewAuthorizeRequestValidationResultWithErr(request, err, "Invalid redirect_uri")
	}
	granted := validators_models.NewAuthorizeRequestValidationResult(pushedRequest())
	for name, tc := range map[string]struct {
		validation  *validators_models.AuthorizeRequestValidationResult
		interaction error
		consumeErr  error
		// want is the record without its time, or "" for none.
		want string
	}{
		"parameters": {
			validation: refused(validRequest(), wicket.AuthorizeErrorsInvalidRequest),
			want:       refusal + `clientId=some-client error=invalid_request description="Invalid redirect_uri"`,
		},
		"parameters without a request": {
			validation: refused(nil, wicket.AuthorizeErrorsInvalidRequest),
			want:       refusal + `clientId="" error=invalid_request description="Invalid redirect_uri"`,
		},
		"parameters of a pushed request that was used": {
			validation: refused(pushedRequest(), wicket.AuthorizeErrorsInvalidScope),
			consumeErr: pushedauth.ErrRequestUriConsumed,
			want:       refusal + `clientId=some-client error=invalid_scope description="Invalid redirect_uri"`,
		},
		"pushed request used before the response": {
			validation: granted,
			consumeErr: pushedauth.ErrRequestUriConsumed,
			want:       refusal + `clientId=some-client error=invalid_request description="The pushed request was already used or removed"`,
		},
		"client gone before the response": {
			validation: granted,
			consumeErr: pushedauth.ErrClientRejected,
			want:       refusal + `clientId=some-client error=invalid_request description="The client of the pushed request is no longer accepted"`,
		},
		"login required":  {validation: granted, interaction: wicket.AuthorizeErrorsLoginRequired},
		"server error":    {validation: refused(validRequest(), wicket.AuthorizeErrorsServerError)},
		"store failure":   {validation: granted, consumeErr: errors.New("store down")},
		"request granted": {validation: granted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &bytes.Buffer{}
			base := authorizeBaseHandler{
				interaction: &fakeInteractionGenerator{response: &responses_models.InteractionResponse{Error: tc.interaction}},
				generator:   &countingGenerator{response: responses_models.NewAuthorizeResponse()},
				session:     &fakeUserSession{},
				logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{
					Level: slog.LevelDebug,
					ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
						if attr.Key == slog.TimeKey {
							return slog.Attr{}
						}
						return attr
					},
				})),
				pushed: &recordingConsumer{err: tc.consumeErr},
			}

			_, _ = base.dispatch(context.Background(), tc.validation, nil)

			if got := strings.TrimSuffix(logs.String(), "\n"); got != tc.want {
				t.Fatalf("logged %q, want %q", got, tc.want)
			}
		})
	}
}
