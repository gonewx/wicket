// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// listedConsent is a consent page that shows the resources of the request and
// answers with the scopes it showed.
func listedConsent(s *loginScene, shown *[]string) {
	s.hostPages.HandleFunc("/host/listed", func(w http.ResponseWriter, r *http.Request) {
		interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
		request, err := interaction.GetAuthorizationContext(r.Context(), r.URL.Query().Get("returnUrl"))
		if err != nil || request == nil {
			http.Error(w, "no authorization request", http.StatusBadRequest)
			return
		}
		*shown = nil
		for _, resource := range request.ValidatedResources.Resources.IdentityResources() {
			*shown = append(*shown, resource.Name)
		}
		for _, scope := range request.ValidatedResources.Resources.ApiScopes() {
			*shown = append(*shown, scope.Name)
		}
		slices.Sort(*shown)
		if err := interaction.GrantConsent(r.Context(), request, &messages.ConsentResponse{ScopesValuesConsented: *shown, RememberConsent: true}, ""); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
}

func consentClient(c *storage_models.Client) {
	c.RequireConsent, c.AllowRememberConsent = true, true
}

// The implicit flow treats a scope that belongs to no API resource, here api,
// like any other API scope.
func TestImplicitFlowWithScopesWithoutResource(t *testing.T) {
	implicit := func(c *storage_models.Client) {
		require.NoError(t, c.SetAllowedGrantTypes(wicket.GrantTypesImplicit))
		c.AllowAccessTokensViaBrowser = true
	}
	inBubble(t, sceneOptions{client: implicit}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		page := s.start(url.Values{"response_type": {"id_token"}, "scope": {"openid api"}})
		s.requirePage(page, "error")
		require.Equal(t, "invalid_scope", page.err)

		// Leaving the scope out, or asking for an access token too, works.
		s.requirePage(s.start(url.Values{"response_type": {"id_token"}, "scope": {"openid"}}), "client")
		s.requirePage(s.start(url.Values{"response_type": {"id_token token"}, "scope": {"openid api"}}), "client")
		s.requirePage(s.start(url.Values{"response_type": {"token"}, "scope": {"api"}}), "client")
	})
}

// The scope api belongs to no API resource.
func TestConsentPageShowsScopesWithoutResource(t *testing.T) {
	for _, scope := range []string{"openid api", "openid  api", " openid api "} {
		inBubble(t, sceneOptions{client: consentClient}, func(t *testing.T, s *loginScene) {
			var shown []string
			listedConsent(s, &shown)
			s.authenticate("alice")
			page := s.start(url.Values{"scope": {scope}})
			s.requirePage(page, "consent")
			require.Equal(t, http.StatusOK, s.get("/host/listed?"+url.Values{"returnUrl": {page.returnUrl}}.Encode()).StatusCode)
			require.Equal(t, []string{"api", "openid"}, shown)

			result := s.open(page.returnUrl)
			s.requireCode(result)
			status, answer := s.post("/connect/token", url.Values{"grant_type": {wicket.GrantTypeAuthorizationCode}, "code": {result.code}, "redirect_uri": {sceneRedirect}})
			require.Equal(t, http.StatusOK, status)
			require.ElementsMatch(t, []string{"openid", "api"}, strings.Split(answer["scope"].(string), " "))

			// The answer was remembered and covers the request.
			s.requireCode(s.start(url.Values{"scope": {scope}}))
		})
	}
}
