// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// recordingAuthorizeValidator returns a valid result for any request and
// records whether it was called, so a test can prove a rejected return URL
// never reaches validation.
type recordingAuthorizeValidator struct {
	calls  int
	values url.Values
}

func (v *recordingAuthorizeValidator) Validate(ctx context.Context, values url.Values, subject *claims.ClaimsPrincipal, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	v.calls++
	v.values = values
	request := validators_models.NewValidatedAuthorizeRequest()
	request.RedirectUri = values.Get("redirect_uri")
	return validators_models.NewAuthorizeRequestValidationResult(request)
}

// userOnlySession is a UserSession whose only implemented method is GetUser;
// any other call panics through the nil embedded interface.
type userOnlySession struct {
	services.UserSession
}

func (userOnlySession) GetUser() *claims.ClaimsPrincipal { return claims.NewClaimsPrincipal() }

const returnUrlTestOrigin = "https://idp.example"

const returnUrlCallbackQuery = "/connect/authorize/callback?client_id=client1&redirect_uri=https%3A%2F%2Fclient1.example%2Fcb&response_type=code&scope=openid"

func newTestOidcReturnUrlParser(allowOrigin bool) (*OidcReturnUrlParser, *recordingAuthorizeValidator) {
	options := config_options.NewWicketOptions()
	options.UserInteraction.AllowOriginInReturnUrl = allowOrigin
	validator := &recordingAuthorizeValidator{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	parser := NewOidcReturnUrlParser(options, validator, userOnlySession{}, fixedServerUrls{base: returnUrlTestOrigin}, logger, nil)
	return parser, validator
}

func TestOidcReturnUrlParserAcceptsLocalCallback(t *testing.T) {
	parser, validator := newTestOidcReturnUrlParser(false)

	if !parser.IsValidReturnUrl(returnUrlCallbackQuery) {
		t.Fatalf("IsValidReturnUrl(%q) = false, want true", returnUrlCallbackQuery)
	}
	request, err := parser.Parse(context.Background(), returnUrlCallbackQuery)
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if request == nil {
		t.Fatal("Parse returned a nil authorization request for a local callback URL")
	}
	if validator.calls != 1 {
		t.Fatalf("validator called %d times, want 1", validator.calls)
	}
	if got := validator.values.Get("client_id"); got != "client1" {
		t.Fatalf("validator got client_id %q, want client1", got)
	}
	if request.RedirectUri != "https://client1.example/cb" {
		t.Fatalf("RedirectUri = %q, want https://client1.example/cb", request.RedirectUri)
	}
}

// TestOidcReturnUrlParserRejectsExternalReturnUrls proves the open redirect is
// closed at the parser: a return URL that a browser resolves to another origin
// is not valid, Parse yields no context and no error, and the validator is
// never called.
func TestOidcReturnUrlParserRejectsExternalReturnUrls(t *testing.T) {
	cases := map[string]string{
		"protocol relative":       "//evil.example" + returnUrlCallbackQuery,
		"backslash":               "/\\evil.example" + returnUrlCallbackQuery,
		"tab after leading slash": "/\t/evil.example" + returnUrlCallbackQuery,
		"newline after slash":     "/\n/evil.example" + returnUrlCallbackQuery,
		"tilde protocol relative": "~//evil.example" + returnUrlCallbackQuery,
		"tilde backslash":         "~/\\evil.example" + returnUrlCallbackQuery,
	}
	for name, returnUrl := range cases {
		t.Run(name, func(t *testing.T) {
			parser, validator := newTestOidcReturnUrlParser(false)

			if parser.IsValidReturnUrl(returnUrl) {
				t.Fatalf("IsValidReturnUrl(%q) = true, want false", returnUrl)
			}
			request, err := parser.Parse(context.Background(), returnUrl)
			if err != nil || request != nil {
				t.Fatalf("Parse(%q) = (%v, %v), want (nil, nil)", returnUrl, request, err)
			}
			if validator.calls != 0 {
				t.Fatalf("validator called %d times, want 0", validator.calls)
			}
		})
	}
}

// TestOidcReturnUrlParserAllowOriginStripsToLocalCheck covers
// AllowOriginInReturnUrl: once the server origin is stripped the remainder
// goes through the same local URL check, so "<origin>//evil.example/..." is
// refused while "<origin>/connect/..." is accepted.
func TestOidcReturnUrlParserAllowOriginStripsToLocalCheck(t *testing.T) {
	parser, validator := newTestOidcReturnUrlParser(true)

	same := returnUrlTestOrigin + returnUrlCallbackQuery
	if !parser.IsValidReturnUrl(same) {
		t.Fatalf("IsValidReturnUrl(%q) = false, want true", same)
	}

	evil := returnUrlTestOrigin + "//evil.example" + returnUrlCallbackQuery
	if parser.IsValidReturnUrl(evil) {
		t.Fatalf("IsValidReturnUrl(%q) = true, want false", evil)
	}
	request, err := parser.Parse(context.Background(), evil)
	if err != nil || request != nil {
		t.Fatalf("Parse(%q) = (%v, %v), want (nil, nil)", evil, request, err)
	}
	if validator.calls != 0 {
		t.Fatalf("validator called %d times, want 0", validator.calls)
	}
}

// failingAuthorizeValidator answers every request with a validation error
// and the partial request validated so far.
type failingAuthorizeValidator struct{ calls int }

func (v *failingAuthorizeValidator) Validate(ctx context.Context, values url.Values, subject *claims.ClaimsPrincipal, phase validators.AuthorizeRequestPhase) *validators_models.AuthorizeRequestValidationResult {
	v.calls++
	request := validators_models.NewValidatedAuthorizeRequest()
	request.ClientId = values.Get("client_id")
	return validators_models.NewAuthorizeRequestValidationResultWithErr(request, wicket.AuthorizeErrorsInvalidRequestObject, "Invalid JWT request")
}

// TestOidcReturnUrlParserValidationErrorIsNoRequest proves a return URL whose
// authorization request no longer validates yields no request and no error,
// instead of a partial request.
func TestOidcReturnUrlParserValidationErrorIsNoRequest(t *testing.T) {
	options := config_options.NewWicketOptions()
	validator := &failingAuthorizeValidator{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	parser := NewOidcReturnUrlParser(options, validator, userOnlySession{}, fixedServerUrls{base: returnUrlTestOrigin}, logger, nil)

	request, err := parser.Parse(context.Background(), returnUrlCallbackQuery)
	if err != nil || request != nil {
		t.Fatalf("Parse = (%+v, %v), want (nil, nil)", request, err)
	}
	if validator.calls != 1 {
		t.Fatalf("validator called %d times, want 1", validator.calls)
	}
}
