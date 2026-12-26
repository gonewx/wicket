// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signingalgorithms

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/responses"
	responses_impl "github.com/gonewx/wicket/responses/impl"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const loginPage = "/account/login"

// conflicting asks for c and d by scope alone.
func conflicting(prompt, consent string) request {
	return request{client: codeClient, responseType: "code", scope: "openid c d", prompt: prompt, consent: consent}
}

// requireRefused checks that the client was told invalid_target and nothing
// else, and that the reason was logged once.
func (f *scene) requireRefused(t *testing.T, client string, got front) {
	t.Helper()
	require.NotNil(t, got.values, "visited %v, error page %+v", got.visited, got.errorPage)
	require.Equal(t, "invalid_target", got.get("error"))
	require.Equal(t, state, got.get("state"))
	require.Equal(t, f.TestServer.URL, got.get("iss"))
	for _, name := range []string{"code", "access_token", "id_token"} {
		require.NotContains(t, got.values, name)
	}
	f.requireConflictLogged(t, client, 1)
}

// requireOnlyC checks an authorization that leaves d out.
func (f *scene) requireOnlyC(t *testing.T, client string, got front) {
	t.Helper()
	require.NotNil(t, got.values, "visited %v, error page %+v", got.visited, got.errorPage)
	require.Empty(t, got.get("error"))
	require.NotEmpty(t, got.get("code"))
	if token := got.get("access_token"); token != "" {
		require.Equal(t, "ES384", algorithmOf(t, token))
	}
	requireSigned(t, "ES384", f.redeem(t, client, got.get("code"), ""))
	f.requireConflictLogged(t, client, 0)
}

// requireLoginFirst checks that the browser of a user who has not signed in
// goes to the login page and that nothing was judged by then.
func (f *scene) requireLoginFirst(t *testing.T, client string, parameters url.Values) {
	t.Helper()
	f.signOut(t)
	f.logs.reset()
	require.Equal(t, loginPage, f.firstStop(t, parameters))
	f.requireConflictLogged(t, client, 0)
}

func TestConflictingApiResourcesAreRefusedAfterConsent(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		request        request
		requireConsent bool
		refused        bool
	}{
		"prompt=consent, d left out":    {conflicting("consent", "openid c"), false, false},
		"prompt=consent, all granted":   {conflicting("consent", "openid c d"), false, true},
		"consent required, d left out":  {conflicting("", "openid c"), true, false},
		"consent required, all granted": {conflicting("", "openid c d"), true, true},
		"no consent":                    {conflicting("", ""), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newConflictScene(t, func(f *scene) { f.client(codeClient).RequireConsent = tc.requireConsent })
			for _, signedIn := range []bool{true, false} {
				if !signedIn {
					f.requireLoginFirst(t, codeClient, tc.request.parameters())
				}
				got := f.authorize(t, tc.request)
				if tc.refused {
					f.requireRefused(t, codeClient, got)
				} else {
					f.requireOnlyC(t, codeClient, got)
				}
			}
		})
	}
}

func TestRequestsWithoutAConflictAreNotRefused(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		request   request
		configure func(*scene)
	}{
		"resources named": {request{client: codeClient, responseType: "code", scope: "openid c d", resources: "c d"}, nil},
		"one resource is only served by name": {conflicting("", ""), func(f *scene) {
			f.api("d").RequireResourceGap = true
		}},
		"reference tokens": {conflicting("", ""), func(f *scene) {
			f.client(codeClient).AccessTokenType = wicket.AccessTokenTypeReference
		}},
		"no access token": {request{client: implicitClient, responseType: "id_token", scope: "openid"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newConflictScene(t, tc.configure)
			f.granted(t, tc.request)
			f.requireConflictLogged(t, tc.request.client, 0)
		})
	}
}

func TestHybridRequestsAreRefusedAfterConsent(t *testing.T) {
	t.Parallel()

	for _, responseType := range []string{"code token", "code id_token", "code id_token token"} {
		t.Run(responseType, func(t *testing.T) {
			t.Parallel()
			f := newConflictScene(t, nil)
			r := request{client: hybridClient, responseType: responseType, scope: "openid c d", prompt: "consent"}
			r.consent = "openid c d"
			f.requireRefused(t, hybridClient, f.authorize(t, r))
			r.consent = "openid c"
			f.requireOnlyC(t, hybridClient, f.authorize(t, r))

			f.requireLoginFirst(t, hybridClient, r.parameters())
			f.requireOnlyC(t, hybridClient, f.authorize(t, r))
			r.prompt, r.consent, r.scope = "", "", "openid c"
			f.requireOnlyC(t, hybridClient, f.authorize(t, r))
		})
	}
}

func TestSilentRequestsReportTheFirstObstacle(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, nil)
	silent := conflicting("none", "")
	f.requireRefused(t, codeClient, f.authorize(t, silent))

	f.client(codeClient).RequireConsent = true
	require.Equal(t, "consent_required", f.authorize(t, silent).get("error"))
	f.requireConflictLogged(t, codeClient, 0)

	f.client(codeClient).RequireConsent = false
	f.signOut(t)
	require.Equal(t, "login_required", f.authorize(t, silent).get("error"))
	f.requireConflictLogged(t, codeClient, 0)
}

func TestPushedRequestsAreConsumedByTheRefusal(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, func(f *scene) { f.EnablePushedAuthorization(pushedauth.Options{}) })
	push := func(r request) url.Values {
		form := r.parameters()
		form.Del("client_id")
		pushed := f.post(t, "/"+wicket.ProtocolRoutePathsPushedAuthorization, r.client, form)
		require.Equal(t, http.StatusCreated, pushed.status, pushed.body)
		return url.Values{"client_id": {r.client}, "request_uri": {pushed.get("request_uri")}}
	}

	r := conflicting("", "")
	parameters := push(r)
	f.requireLoginFirst(t, codeClient, parameters)
	// It was not consumed: the user can sign in and go on.
	f.requireRefused(t, codeClient, f.browse(t, r, parameters))
	again := f.browse(t, r, parameters)
	require.Nil(t, again.values)
	require.NotNil(t, again.errorPage)
	require.Equal(t, "invalid_request_uri", again.errorPage.Error)
	f.requireConflictLogged(t, codeClient, 0)

	r = conflicting("consent", "openid c")
	f.requireOnlyC(t, codeClient, f.browse(t, r, push(r)))
}

// askingConsent is a consent service of the host that always asks.
type askingConsent struct{ services.ConsentService }

func (askingConsent) RequiresConsent(context.Context, *claims.ClaimsPrincipal, *storage_models.Client, []*validators_models.ParsedScopeValue) (bool, error) {
	return true, nil
}

func askingInteraction(p godi.Provider) responses.AuthorizeInteractionResponseGenerator {
	return responses_impl.NewAuthorizeInteractionResponseGenerator(
		godi.GetRequired[*slog.Logger](p),
		godi.GetRequired[services.SystemClock](p),
		godi.GetRequired[*config_options.WicketOptions](p),
		askingConsent{godi.GetRequired[services.ConsentService](p)},
		godi.GetRequired[services.ProfileService](p),
		godi.GetRequired[services.ServerUrls](p),
		godi.GetRequired[*di.ServerConfig](p).AuthorizationParametersMessageStore(),
	)
}

func TestTheConsentServiceOfTheHostIsAskedFirst(t *testing.T) {
	t.Parallel()

	f := newConflictScene(t, func(f *scene) {
		f.endpoints[integration_common.AuthorizeEndpoint] = func(p godi.Provider) (hosting.EndpointHandler, error) {
			return handlers.NewAuthorizeHandlerWithOptions(
				godi.GetRequired[validators.AuthorizeRequestValidator](p),
				askingInteraction(p),
				godi.GetRequired[responses.AuthorizeResponseGenerator](p),
				godi.GetRequired[services.UserSession](p),
				godi.GetRequired[*config_options.WicketOptions](p),
				godi.GetRequired[*slog.Logger](p),
			), nil
		}
		f.endpoints[integration_common.AuthorizeEndpoint+"/callback"] = func(p godi.Provider) (hosting.EndpointHandler, error) {
			parameters, _ := godi.Get[storage.AuthorizationParametersMessageStore](p)
			return handlers.NewAuthorizeCallbackHandlerWithOptions(
				godi.GetRequired[validators.AuthorizeRequestValidator](p),
				askingInteraction(p),
				godi.GetRequired[responses.AuthorizeResponseGenerator](p),
				godi.GetRequired[services.UserSession](p),
				godi.GetRequired[storage.ConsentMessageStore](p),
				parameters,
				godi.GetRequired[*config_options.WicketOptions](p),
				godi.GetRequired[*slog.Logger](p),
			), nil
		}
	})
	require.False(t, f.client(codeClient).RequireConsent)
	got := f.authorize(t, conflicting("", "openid c"))
	require.True(t, f.ConsentWasCalled)
	require.False(t, strings.HasPrefix(got.visited[0], redirectUri))
	f.requireOnlyC(t, codeClient, got)
	f.requireRefused(t, codeClient, f.authorize(t, conflicting("", "openid c d")))
}
