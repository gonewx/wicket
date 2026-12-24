// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// The scope parameter is bounded by InputLengthRestrictions.Scope, not by the
// client secret limit; the default built from the client's allowed scopes is
// no input and is not bounded.
func TestTokenRequestScopeLengthLimit(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		scope       string
		scopeLimit  int
		secretLimit int
		wantErr     error
	}{
		"longer than the secret limit":  {scope: "resource", scopeLimit: 300, secretLimit: 3},
		"longer than the scope limit":   {scope: "resource", scopeLimit: 3, secretLimit: 100, wantErr: wicket.TokenErrorsInvalidScope},
		"default longer than the limit": {scopeLimit: 3, secretLimit: 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newTokenGrantFixture(t)
			f.options.InputLengthRestrictions.Scope = tc.scopeLimit
			f.options.InputLengthRestrictions.ClientSecret = tc.secretLimit
			parameters := url.Values{wicket.TokenRequestGrantType: {wicket.GrantTypeClientCredentials}}
			if tc.scope != "" {
				parameters.Set(wicket.TokenRequestScope, strings.TrimSpace(tc.scope))
			}

			result, err := f.validator.ValidateRequest(context.Background(), parameters, grantTestSecretResult(t, "client"))
			if err != nil {
				t.Fatalf("ValidateRequest: %v", err)
			}
			if !errors.Is(result.Error, tc.wantErr) {
				t.Fatalf("error = %v, want %v", result.Error, tc.wantErr)
			}
		})
	}
}
