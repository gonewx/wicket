// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/test/storeerrecho"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// scriptedIdentityTokens answers every identity token as the test says.
type scriptedIdentityTokens struct {
	validators.TokenValidator
	result *validators_models.TokenValidationResult
	err    error
}

func (s scriptedIdentityTokens) ValidateIdentityToken(context.Context, string, string, bool) (*validators_models.TokenValidationResult, error) {
	return s.result, s.err
}

type everyUserActive struct{ services.ProfileService }

func (everyUserActive) IsActive(ctx *models_contexts.IsActiveContext) { ctx.IsActive = true }

func unsignedToken(header, payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(header)) + "." + encode([]byte(payload)) + ".c2ln"
}

func TestDefaultUserValidatorDecisions(t *testing.T) {
	t.Parallel()

	valid := func(subject any) *validators_models.TokenValidationResult {
		result := validators_models.NewTokenValidationResult()
		result.Claims = []*claims.Claim{
			nil,
			claims.NewClaim(claims.WithClaimType("email"), claims.WithClaimValue("alice@example.com")),
			claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue(subject)),
		}
		return result
	}
	plain := unsignedToken(`{"alg":"ES256"}`, `{"sub":"alice"}`)
	unknown := wicket.BackchannelAuthenticationErrorsUnknownUserId
	for name, tc := range map[string]struct {
		tokens  validators.TokenValidator
		profile services.ProfileService
		hint    validators_models.BackchannelAuthenticationUserValidationContext
		want    error
	}{
		"no typ":                {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: plain}},
		"typ in lower case":     {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: unsignedToken(`{"typ":"jwt"}`, `{}`)}},
		"another typ":           {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: unsignedToken(`{"typ":"at+jwt"}`, `{}`)}, want: unknown},
		"typ that is no string": {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: unsignedToken(`{"typ":null}`, `{}`)}, want: unknown},
		"client_id":             {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: unsignedToken(`{"typ":"JWT"}`, `{"client_id":null}`)}, want: unknown},
		"no compact form":       {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: `{"payload":""}`}, want: unknown},
		"subject no string":     {tokens: scriptedIdentityTokens{result: valid(7)}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: plain}, want: unknown},
		"no result":             {tokens: scriptedIdentityTokens{}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: plain}, want: unknown},
		"no token validator":    {profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: plain}, want: wicket.AuthorizeErrorsServerError},
		"no profile service":    {tokens: scriptedIdentityTokens{result: valid("alice")}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: plain}, want: wicket.AuthorizeErrorsServerError},
		"two hints":             {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, hint: validators_models.BackchannelAuthenticationUserValidationContext{IdTokenHint: plain, LoginHint: "alice"}, want: wicket.TokenErrorsInvalidRequest},
		"no hint":               {tokens: scriptedIdentityTokens{result: valid("alice")}, profile: everyUserActive{}, want: wicket.TokenErrorsInvalidRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hint := tc.hint
			hint.Client = newCIBAClient(t)
			err := NewBackchannelAuthenticationUserValidator(tc.tokens, tc.profile, false, nil).Validate(context.Background(), &hint)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || hint.Subject != nil {
					t.Fatalf("error %v, subject %v; want %v and no subject", err, hint.Subject, tc.want)
				}
				return
			}
			if err != nil || hint.Subject == nil {
				t.Fatalf("error %v, subject %v", err, hint.Subject)
			}
			if sub := hint.Subject.FindFirst("sub"); sub == nil || sub.Value != "alice" {
				t.Fatalf("subject %v, want alice", sub)
			}
			if hint.Subject.FindFirst("email") != nil {
				t.Fatal("the subject carries a further claim of the token")
			}
		})
	}
}

// TestStoreErrRedactionDefaultUserValidator hands the validator a failure whose
// text repeats what a store was given.
func TestStoreErrRedactionDefaultUserValidator(t *testing.T) {
	t.Parallel()

	const secret = "client-secret-91c"
	failure := &storeerrecho.Error{Method: "ClientStore.FindClientById", Args: []string{secret}}
	validator := NewBackchannelAuthenticationUserValidator(scriptedIdentityTokens{err: failure}, everyUserActive{}, false, nil)
	err := validator.Validate(context.Background(), &validators_models.BackchannelAuthenticationUserValidationContext{
		IdTokenHint: "a.b.c", Client: newCIBAClient(t),
	})
	if !errors.Is(err, wicket.AuthorizeErrorsServerError) || !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("error = %v, want the server error with its cause", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error text %q repeats the store error", err)
	}
}
