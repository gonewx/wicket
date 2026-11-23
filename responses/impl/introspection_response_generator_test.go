// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"io"
	"log/slog"
	"reflect"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestIntrospectionResponseNormalizesTheConfirmation(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		cnf  any
		want any
	}{
		"object":                 {cnf: map[string]any{"jkt": "t"}, want: map[string]any{"jkt": "t"}},
		"object text":            {cnf: `{"jkt":"t"}`, want: map[string]any{"jkt": "t"}},
		"array text":             {cnf: `["x"]`, want: `["x"]`},
		"broken text":            {cnf: `{"jkt":`, want: `{"jkt":`},
		"null text":              {cnf: `null`, want: `null`},
		"plain string":           {cnf: "plain", want: "plain"},
		"bytes stay as they are": {cnf: []byte(`{"jkt":"t"}`), want: []byte(`{"jkt":"t"}`)},
	}
	generator := NewIntrospectionResponseGenerator(slog.New(slog.NewTextHandler(io.Discard, nil)))
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := &validators_models.IntrospectionRequestValidationResult{
				IsActive: true,
				Api:      &storage_models.ApiResource{Scopes: []string{"api"}},
				Claims: []*claims.Claim{
					claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("bob")),
					claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesScope), claims.WithClaimValue("api")),
					claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesConfirmation), claims.WithClaimValue(tc.cnf)),
				},
			}
			response := generator.Handle(context.Background(), result)
			if response["active"] != true {
				t.Fatalf("active = %v, want true", response["active"])
			}
			if got := response[wicket.JwtClaimTypesConfirmation]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("cnf = %#v, want %#v", got, tc.want)
			}
			if response[wicket.JwtClaimTypesSubject] != "bob" || response["scope"] != "api" {
				t.Fatalf("response = %v, want sub bob and scope api", response)
			}
		})
	}
}
