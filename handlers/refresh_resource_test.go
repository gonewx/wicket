// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestRefreshNeedsResource(t *testing.T) {
	for name, tt := range map[string]struct {
		grantType, scope, resource string
		remaining                  []string
		want                       bool
	}{
		"nothing remains":          {wicket.GrantTypeRefreshToken, "billing.read", "", nil, true},
		"something remains":        {wicket.GrantTypeRefreshToken, "billing.read openid", "", []string{"openid"}, false},
		"no scope parameter":       {wicket.GrantTypeRefreshToken, "", "", nil, false},
		"scope parameter is blank": {wicket.GrantTypeRefreshToken, " ", "", nil, false},
		"the request names it":     {wicket.GrantTypeRefreshToken, "billing.read", "https://billing.example", nil, false},
		"another grant type":       {wicket.GrantTypeClientCredentials, "billing.read", "", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			request := validators_models.NewValidatedTokenRequest()
			request.GrantType = tt.grantType
			request.RequestedResourceGap = tt.resource
			request.Raw = url.Values{"scope": {tt.scope}}
			request.ValidatedResources = validators_models.NewResourceValidationResult()
			for _, scope := range tt.remaining {
				request.ValidatedResources.ParsedScopes = append(request.ValidatedResources.ParsedScopes, &validators_models.ParsedScopeValue{RawValue: scope, ParsedName: scope})
			}
			if got := refreshNeedsResource(request); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
