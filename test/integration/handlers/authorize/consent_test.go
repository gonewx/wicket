// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package authorize

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models"
	models_messages "github.com/gonewx/wicket/models/messages"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	test_common "github.com/gonewx/wicket/test/common"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/stretchr/testify/require"
)

type ConsentTests struct {
	mockPipeline *integration_common.WicketPipeline
}

func newConsentTests() *ConsentTests {
	pipiline := integration_common.NewWicketPipeline()

	client1 := storage_models.NewClient()
	client1.ClientId = "client1"
	err := client1.SetAllowedGrantTypes(wicket.GrantTypesImplicit)
	if err != nil {
		panic(err)
	}
	client1.RequireConsent = false

	client1.AllowedScopes = []string{"openid", "profile"}
	client1.RedirectUris = []string{"https://client1/callback"}
	client1.AllowAccessTokensViaBrowser = true

	client2 := storage_models.NewClient()
	client2.ClientId = "client2"
	err = client2.SetAllowedGrantTypes(wicket.GrantTypesImplicit)
	if err != nil {
		panic(err)
	}
	client2.RequireConsent = true

	client2.AllowedScopes = []string{"openid", "profile", "api1", "api2"}
	client2.RedirectUris = []string{"https://client2/callback"}
	client2.AllowAccessTokensViaBrowser = true

	client3 := storage_models.NewClient()
	client3.ClientId = "client3"
	err = client3.SetAllowedGrantTypes(wicket.GrantTypesImplicit)
	if err != nil {
		panic(err)
	}
	client3.RequireConsent = false

	client3.AllowedScopes = []string{"openid", "profile", "api1", "api2"}
	client3.RedirectUris = []string{"https://client3/callback"}
	client3.AllowAccessTokensViaBrowser = true
	client3.IdentityProviderRestrictions = []string{"google"}

	pipiline.Clients = []*storage_models.Client{client1, client2, client3}

	pipiline.Users = append(pipiline.Users, test.NewTestUser())
	pipiline.Users[0].SubjectId = "bob"
	pipiline.Users[0].Username = "bob"
	pipiline.Users[0].Claims = []*claimspkg.Claim{
		claimspkg.NewClaim(
			claimspkg.WithClaimType("name"), claimspkg.WithClaimValue("Bob Loblaw"),
		),
		claimspkg.NewClaim(
			claimspkg.WithClaimType("email"), claimspkg.WithClaimValue("bob@loblaw.com"),
		),
		claimspkg.NewClaim(
			claimspkg.WithClaimType("role"), claimspkg.WithClaimValue("Attorney"),
		),
	}

	pipiline.IdentityScopes = append(pipiline.IdentityScopes, storage_models.IdentityResourcesOpenId())
	pipiline.IdentityScopes = append(pipiline.IdentityScopes, storage_models.IdentityResourcesProfile())
	pipiline.IdentityScopes = append(pipiline.IdentityScopes, storage_models.IdentityResourcesEmail())

	pipiline.ApiResources = append(pipiline.ApiResources, storage_models.NewApiResource())
	pipiline.ApiResources[0].Name = "api1"
	pipiline.ApiResources[0].Scopes = []string{"api1", "api2"}

	pipiline.ApiScopes = append(pipiline.ApiScopes, []*storage_models.ApiScope{
		storage_models.NewApiScope(),
		storage_models.NewApiScope(),
	}...)
	pipiline.ApiScopes[0].Name = "api1"
	pipiline.ApiScopes[1].Name = "api2"

	pipiline.Initialize()

	return &ConsentTests{
		mockPipeline: pipiline,
	}
}

func TestClient_requires_consent_should_show_consent_page(t *testing.T) {
	a := require.New(t)

	ti := newConsentTests()

	err := ti.mockPipeline.Login("bob")
	a.NoError(err)

	routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
		&integration_common.AuthorizeUrl{
			ClientId:     "client2",
			ResponseType: "id_token",
			Scope:        "openid",
			RedirectUri:  "https://client2/callback",
			State:        "123_state",
			Nonce:        "123_nonce",
		},
	)
	a.NoError(err)

	_, err = ti.mockPipeline.BrowserClient.Get(routePath.String())

	a.NoError(err)
	a.True(ti.mockPipeline.ConsentWasCalled)
}

func TestConsent_page_should_have_authorization_params(t *testing.T) {
	a := require.New(t)

	storeTypes := []string{"nil", "query_string", "distributed"}
	for _, storeType := range storeTypes {
		t.Run(storeType, func(t *testing.T) {
			ti := newConsentTests()

			switch storeType {
			case "nil":
			case "query_string":
				ti.mockPipeline.AuthorizationParametersMessageStore = test_common.NewQueryStringAuthorizationParametersMessageStore()

			case "distributed":
				// TODO:
			}

			user := models.NewLocalUser(models.WithLocalUserSubjectId("bob"))
			user.Tenant = "tenant_value"

			subject, err := user.CreatePrincipal()
			a.NoError(err)

			err = ti.mockPipeline.LoginWithPrincipal(subject)
			a.NoError(err)

			routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
				&integration_common.AuthorizeUrl{
					ClientId:     "client2",
					ResponseType: "id_token token",
					Scope:        "openid api1 api2",
					RedirectUri:  "https://client2/callback",
					State:        "123_state",
					Nonce:        "123_nonce",
					AcrValues:    "acr_1 acr_2 tenant:tenant_value",
					Extra: url.Values{
						"display":    []string{"popup"}, // must use a valid value form the spec for display
						"ui_locales": []string{"ui_locale_value"},
						"custom_foo": []string{"foo_value"},
					},
				},
			)
			a.NoError(err)

			_, err = ti.mockPipeline.BrowserClient.Get(routePath.String())
			a.NoError(err)

			consentRequest := ti.mockPipeline.ConsentRequest
			a.NotNil(consentRequest)
			a.Equal("client2", consentRequest.Client.ClientId)
			a.Equal("popup", consentRequest.DisplayMode)
			a.Equal("ui_locale_value", consentRequest.UiLocales)
			a.Equal("tenant_value", consentRequest.Tenant)
			a.ElementsMatch([]string{"acr_2", "acr_1"}, consentRequest.AcrValues)
			a.True(consentRequest.Parameters.Has("custom_foo"))
			a.Equal("foo_value", consentRequest.Parameters.Get("custom_foo"))
			a.ElementsMatch([]string{"api2", "openid", "api1"}, consentRequest.ValidatedResources.RawScopeValues())
		})
	}
}

func TestConsent_response_should_allow_successful_authorization_response(t *testing.T) {
	a := require.New(t)

	storeTypes := []string{"nil", "query_string", "distributed"}
	for _, storeType := range storeTypes {
		t.Run(storeType, func(t *testing.T) {
			ti := newConsentTests()

			switch storeType {
			case "nil":
			case "query_string":
				ti.mockPipeline.AuthorizationParametersMessageStore = test_common.NewQueryStringAuthorizationParametersMessageStore()

			case "distributed":
				// TODO:
			}

			err := ti.mockPipeline.Login("bob")
			a.NoError(err)

			ti.mockPipeline.ConsentResponse = models_messages.NewConsentResponse()
			ti.mockPipeline.ConsentResponse.ScopesValuesConsented = []string{"openid", "api2"}

			ti.mockPipeline.BrowserClient.StopRedirectingAfter = 2

			routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
				&integration_common.AuthorizeUrl{
					ClientId:     "client2",
					ResponseType: "id_token token",
					Scope:        "openid profile api1 api2",
					RedirectUri:  "https://client2/callback",
					State:        "123_state",
					Nonce:        "123_nonce",
				},
			)
			a.NoError(err)

			response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
			a.NoError(err)

			a.Equal(http.StatusFound, response.StatusCode)

			location := response.Header.Get("Location")
			a.True(strings.HasPrefix(location, "https://client2/callback"))

			u, err := url.Parse(location)
			a.NoError(err)

			fragments, _ := url.ParseQuery(u.Fragment)
			a.Empty(fragments.Get("error"))
			a.NotEmpty(fragments.Get("id_token"))
			a.Equal("123_state", fragments.Get("state"))
			scopes := strings.Split(fragments.Get("scope"), " ")
			a.ElementsMatch(scopes, []string{"api2", "openid"})
		})
	}
}

func TestConsent_response_should_reject_modified_request_params(t *testing.T) {
	a := require.New(t)

	ti := newConsentTests()

	err := ti.mockPipeline.Login("bob")
	a.NoError(err)

	ti.mockPipeline.ConsentResponse = models_messages.NewConsentResponse()
	ti.mockPipeline.ConsentResponse.ScopesValuesConsented = []string{"openid", "api2"}
	ti.mockPipeline.BrowserClient.AllowAutoRedirect = false

	routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
		&integration_common.AuthorizeUrl{
			ClientId:     "client2",
			ResponseType: "id_token token",
			Scope:        "openid profile api2",
			RedirectUri:  "https://client2/callback",
			State:        "123_state",
			Nonce:        "123_nonce",
		},
	)
	a.NoError(err)

	response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
	a.NoError(err)

	a.Equal(http.StatusFound, response.StatusCode)
	location := response.Header.Get("Location")
	a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"))

	response, err = ti.mockPipeline.BrowserClient.Get(location)
	a.NoError(err)

	a.Equal(http.StatusFound, response.StatusCode)
	location = response.Header.Get("Location")
	a.True(strings.HasPrefix(location, "/connect/authorize/callback"))

	modifiedAuthorizeCallback := ti.mockPipeline.TestServer.URL + location
	modifiedAuthorizeCallback = strings.Replace(modifiedAuthorizeCallback, "api2", "api1%20api2", -1)

	response, err = ti.mockPipeline.BrowserClient.Get(modifiedAuthorizeCallback)
	a.NoError(err)

	a.Equal(http.StatusFound, response.StatusCode)
	location = response.Header.Get("Location")
	a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"))

}

func TestConsent_response_missing_required_scopes_should_error(t *testing.T) {
	a := require.New(t)

	ti := newConsentTests()

	err := ti.mockPipeline.Login("bob")
	a.NoError(err)

	ti.mockPipeline.ConsentResponse = models_messages.NewConsentResponse()
	ti.mockPipeline.ConsentResponse.ScopesValuesConsented = []string{"api2"}
	ti.mockPipeline.BrowserClient.StopRedirectingAfter = 2

	routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
		&integration_common.AuthorizeUrl{
			ClientId:     "client2",
			ResponseType: "id_token token",
			Scope:        "openid profile api1 api2",
			RedirectUri:  "https://client2/callback",
			State:        "123_state",
			Nonce:        "123_nonce",
		},
	)
	a.NoError(err)

	response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
	a.NoError(err)

	a.Equal(http.StatusFound, response.StatusCode)
	location := response.Header.Get("Location")
	a.True(strings.HasPrefix(location, "https://client2/callback"))

	u, err := url.Parse(location)
	a.NoError(err)

	fragments, _ := url.ParseQuery(u.Fragment)
	a.Equal("access_denied", fragments.Get("error"))
	a.Equal("123_state", fragments.Get("state"))

}

func TestConsent_response_of_temporarily_unavailable_should_return_error_to_client(t *testing.T) {
	a := require.New(t)

	storeTypes := []string{"nil", "query_string", "distributed"}
	for _, storeType := range storeTypes {
		t.Run(storeType, func(t *testing.T) {
			ti := newConsentTests()

			switch storeType {
			case "nil":
			case "query_string":
				ti.mockPipeline.AuthorizationParametersMessageStore = test_common.NewQueryStringAuthorizationParametersMessageStore()

			case "distributed":
				// TODO:
			}

			err := ti.mockPipeline.Login("bob")
			a.NoError(err)

			e := models_messages.TemporarilyUnavailable
			ti.mockPipeline.ConsentResponse = models_messages.NewConsentResponse()
			ti.mockPipeline.ConsentResponse.Error = &e
			ti.mockPipeline.ConsentResponse.ErrorDescription = "some description"

			ti.mockPipeline.BrowserClient.StopRedirectingAfter = 2

			routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
				&integration_common.AuthorizeUrl{
					ClientId:     "client2",
					ResponseType: "id_token token",
					Scope:        "openid profile api1 api2",
					RedirectUri:  "https://client2/callback",
					State:        "123_state",
					Nonce:        "123_nonce",
				},
			)
			a.NoError(err)

			response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
			a.NoError(err)

			a.Equal(http.StatusFound, response.StatusCode)

			location := response.Header.Get("Location")
			a.True(strings.HasPrefix(location, "https://client2/callback"))

			u, err := url.Parse(location)
			a.NoError(err)

			fragments, _ := url.ParseQuery(u.Fragment)
			a.Equal("temporarily_unavailable", fragments.Get("error"))
			a.Equal("some description", fragments.Get("error_description"))
		})
	}
}

// DW-126: a host refusing on the consent page via InteractionService.DenyAuthorization
// must surface access_denied to the client rather than re-entering the consent page.
func TestConsent_denied_by_host_should_return_access_denied_to_client(t *testing.T) {
	storeTypes := []string{"nil", "query_string"}
	for _, storeType := range storeTypes {
		t.Run(storeType, func(t *testing.T) {
			a := require.New(t)
			ti := newConsentTests()

			if storeType == "query_string" {
				ti.mockPipeline.AuthorizationParametersMessageStore = test_common.NewQueryStringAuthorizationParametersMessageStore()
			}

			err := ti.mockPipeline.Login("bob")
			a.NoError(err)

			ti.mockPipeline.ConsentDenied = true

			ti.mockPipeline.BrowserClient.StopRedirectingAfter = 2

			routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
				&integration_common.AuthorizeUrl{
					ClientId:     "client2",
					ResponseType: "id_token token",
					Scope:        "openid profile api1 api2",
					RedirectUri:  "https://client2/callback",
					State:        "123_state",
					Nonce:        "123_nonce",
				},
			)
			a.NoError(err)

			response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
			a.NoError(err)

			a.True(ti.mockPipeline.ConsentWasCalled)
			a.Equal(http.StatusFound, response.StatusCode)

			location := response.Header.Get("Location")
			a.True(strings.HasPrefix(location, "https://client2/callback"), location)

			u, err := url.Parse(location)
			a.NoError(err)

			fragments, _ := url.ParseQuery(u.Fragment)
			a.Equal("access_denied", fragments.Get("error"))
			a.Equal("123_state", fragments.Get("state"))
			a.Empty(fragments.Get("id_token"))
			a.Empty(fragments.Get("access_token"))
		})
	}
}

// consentMessageCookiePrefix mirrors the prefix derivation in NewMessageCookie.
var consentMessageCookiePrefix = fmt.Sprintf("%T", (*models_messages.ConsentResponse)(nil)) + "."

// consentMessageSetCookie returns the consent message cookie set by response, if any.
func consentMessageSetCookie(response *http.Response) *http.Cookie {
	for _, c := range response.Cookies() {
		if strings.HasPrefix(c.Name, consentMessageCookiePrefix) {
			return c
		}
	}
	return nil
}

// DW-33: the consent message cookie must be written and cleared with the same
// explicit Path so that a replayed callback cannot reuse the consent.
func TestConsent_response_cookie_should_be_consumed_once(t *testing.T) {
	a := require.New(t)

	ti := newConsentTests()

	err := ti.mockPipeline.Login("bob")
	a.NoError(err)

	ti.mockPipeline.ConsentResponse = models_messages.NewConsentResponse()
	ti.mockPipeline.ConsentResponse.ScopesValuesConsented = []string{"openid", "api2"}
	ti.mockPipeline.BrowserClient.AllowAutoRedirect = false

	routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
		&integration_common.AuthorizeUrl{
			ClientId:     "client2",
			ResponseType: "id_token token",
			Scope:        "openid profile api2",
			RedirectUri:  "https://client2/callback",
			State:        "123_state",
			Nonce:        "123_nonce",
		},
	)
	a.NoError(err)

	response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	location := response.Header.Get("Location")
	a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"))

	response, err = ti.mockPipeline.BrowserClient.Get(location)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	written := consentMessageSetCookie(response)
	a.NotNil(written)
	location = response.Header.Get("Location")
	a.True(strings.HasPrefix(location, "/connect/authorize/callback"))

	callbackUrl := ti.mockPipeline.TestServer.URL + location
	response, err = ti.mockPipeline.BrowserClient.Get(callbackUrl)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	a.True(strings.HasPrefix(response.Header.Get("Location"), "https://client2/callback"))
	cleared := consentMessageSetCookie(response)
	a.NotNil(cleared)
	a.Equal(written.Name, cleared.Name)
	a.True(cleared.Expires.Before(time.Now()), "callback Set-Cookie must delete the consent message cookie")

	// replay the same callback: the consent must not be reused
	response, err = ti.mockPipeline.BrowserClient.Get(callbackUrl)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	location = response.Header.Get("Location")
	a.False(strings.HasPrefix(location, "https://client2/callback"))
	a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"))

	// write and clear must carry the same explicit Path
	a.Equal("/", written.Path)
	a.Equal(written.Path, cleared.Path)
}

// DW-414: an anonymous user cancelling on the login page, refused by the host
// via InteractionService.DenyAuthorization, must surface access_denied to the
// client instead of being sent back to the login page.
func TestLogin_denied_by_host_for_anonymous_user_should_return_access_denied_to_client(t *testing.T) {
	storeTypes := []string{"nil", "query_string"}
	for _, storeType := range storeTypes {
		t.Run(storeType, func(t *testing.T) {
			a := require.New(t)
			ti := newConsentTests()

			if storeType == "query_string" {
				ti.mockPipeline.AuthorizationParametersMessageStore = test_common.NewQueryStringAuthorizationParametersMessageStore()
			}

			ti.mockPipeline.LoginDenied = true
			ti.mockPipeline.BrowserClient.AllowAutoRedirect = false

			routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
				&integration_common.AuthorizeUrl{
					ClientId:     "client2",
					ResponseType: "id_token token",
					Scope:        "openid profile api1 api2",
					RedirectUri:  "https://client2/callback",
					State:        "123_state",
					Nonce:        "123_nonce",
				},
			)
			a.NoError(err)

			// authorize -> login page
			response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
			a.NoError(err)
			a.Equal(http.StatusFound, response.StatusCode)
			loginLocation := response.Header.Get("Location")
			a.True(strings.HasPrefix(loginLocation, ti.mockPipeline.TestServer.URL+integration_common.LoginPage), loginLocation)

			// login page cancels -> callback
			response, err = ti.mockPipeline.BrowserClient.Get(loginLocation)
			a.NoError(err)
			a.True(ti.mockPipeline.LoginWasCalled)
			// a nil LoginRequest makes DenyAuthorization record nothing.
			a.NotNil(ti.mockPipeline.LoginRequest)
			a.False(ti.mockPipeline.LoginDenied)
			a.Equal(http.StatusFound, response.StatusCode)
			written := consentMessageSetCookie(response)
			a.NotNil(written)
			location := response.Header.Get("Location")
			a.True(strings.HasPrefix(location, "/connect/authorize/callback"), location)

			// callback -> client with the refusal
			callbackUrl := ti.mockPipeline.TestServer.URL + location
			response, err = ti.mockPipeline.BrowserClient.Get(callbackUrl)
			a.NoError(err)
			a.Equal(http.StatusFound, response.StatusCode)
			location = response.Header.Get("Location")
			a.True(strings.HasPrefix(location, "https://client2/callback"), location)

			u, err := url.Parse(location)
			a.NoError(err)
			fragments, _ := url.ParseQuery(u.Fragment)
			a.Equal("access_denied", fragments.Get("error"))
			a.Equal("123_state", fragments.Get("state"))
			a.Empty(fragments.Get("id_token"))
			a.Empty(fragments.Get("access_token"))
			a.Empty(fragments.Get("code"))

			cleared := consentMessageSetCookie(response)
			a.NotNil(cleared)
			a.Equal(written.Name, cleared.Name)
			a.True(cleared.Expires.Before(time.Now()), "callback Set-Cookie must delete the consent message cookie")

			// replay the same callback: the refusal was consumed, back to login
			response, err = ti.mockPipeline.BrowserClient.Get(callbackUrl)
			a.NoError(err)
			a.Equal(http.StatusFound, response.StatusCode)
			location = response.Header.Get("Location")
			a.False(strings.HasPrefix(location, "https://client2/callback"), location)
			a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+integration_common.LoginPage), location)
		})
	}
}

// DW-416: an authenticated user sent back to the login page by prompt=login or
// max_age=0 who cancels there, refused by the host via
// InteractionService.DenyAuthorization, must surface access_denied to the
// client, even though the client needs no consent.
func TestLogin_denied_by_host_for_authenticated_user_should_return_access_denied_to_client(t *testing.T) {
	stages := map[string]url.Values{
		"prompt_login": {"prompt": {"login"}},
		"max_age_0":    {"max_age": {"0"}},
	}
	storeTypes := []string{"nil", "query_string"}
	for stageName, extra := range stages {
		for _, storeType := range storeTypes {
			t.Run(stageName+"/"+storeType, func(t *testing.T) {
				a := require.New(t)
				ti := newConsentTests()

				if storeType == "query_string" {
					ti.mockPipeline.AuthorizationParametersMessageStore = test_common.NewQueryStringAuthorizationParametersMessageStore()
				}

				a.NoError(ti.mockPipeline.Login("bob"))
				ti.mockPipeline.LoginDenied = true
				ti.mockPipeline.BrowserClient.AllowAutoRedirect = false

				routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
					&integration_common.AuthorizeUrl{
						ClientId:     "client1",
						ResponseType: "id_token token",
						Scope:        "openid profile",
						RedirectUri:  "https://client1/callback",
						State:        "123_state",
						Nonce:        "123_nonce",
						Extra:        extra,
					},
				)
				a.NoError(err)

				// authorize -> login page despite the session
				response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
				a.NoError(err)
				a.Equal(http.StatusFound, response.StatusCode)
				loginLocation := response.Header.Get("Location")
				a.True(strings.HasPrefix(loginLocation, ti.mockPipeline.TestServer.URL+integration_common.LoginPage), loginLocation)

				// login page cancels -> callback
				response, err = ti.mockPipeline.BrowserClient.Get(loginLocation)
				a.NoError(err)
				a.True(ti.mockPipeline.LoginWasCalled)
				a.NotNil(ti.mockPipeline.LoginRequest)
				a.False(ti.mockPipeline.LoginDenied)
				a.Equal(http.StatusFound, response.StatusCode)
				written := consentMessageSetCookie(response)
				a.NotNil(written)
				location := response.Header.Get("Location")
				a.True(strings.HasPrefix(location, "/connect/authorize/callback"), location)

				// callback -> client with the refusal, no tokens
				response, err = ti.mockPipeline.BrowserClient.Get(ti.mockPipeline.TestServer.URL + location)
				a.NoError(err)
				a.Equal(http.StatusFound, response.StatusCode)
				location = response.Header.Get("Location")
				a.True(strings.HasPrefix(location, "https://client1/callback"), location)

				u, err := url.Parse(location)
				a.NoError(err)
				fragments, _ := url.ParseQuery(u.Fragment)
				a.Equal("access_denied", fragments.Get("error"))
				a.Equal("123_state", fragments.Get("state"))
				a.Empty(fragments.Get("id_token"))
				a.Empty(fragments.Get("access_token"))
				a.Empty(fragments.Get("code"))

				cleared := consentMessageSetCookie(response)
				a.NotNil(cleared)
				a.Equal(written.Name, cleared.Name)
				a.True(cleared.Expires.Before(time.Now()), "callback Set-Cookie must delete the consent message cookie")
			})
		}
	}
}

// DW-160: a consent remembered for client2 lets a later request for a subset of
// the remembered scopes skip the consent page (also under prompt=none), while a
// request exceeding them, or a consent given without "remember", still asks.
func TestRemembered_consent_should_skip_consent_page_for_covered_scopes(t *testing.T) {
	authorize := func(a *require.Assertions, ti *ConsentTests, scope string, extra url.Values) *http.Response {
		ti.mockPipeline.ConsentWasCalled = false
		ti.mockPipeline.ConsentResponse = nil
		ti.mockPipeline.BrowserClient.AllowAutoRedirect = false
		routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
			&integration_common.AuthorizeUrl{
				ClientId:     "client2",
				ResponseType: "id_token token",
				Scope:        scope,
				RedirectUri:  "https://client2/callback",
				State:        "123_state",
				Nonce:        "123_nonce",
				Extra:        extra,
			},
		)
		a.NoError(err)
		response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
		a.NoError(err)
		a.Equal(http.StatusFound, response.StatusCode)
		return response
	}
	consentFirst := func(a *require.Assertions, ti *ConsentTests, remember bool, extra url.Values) {
		ti.mockPipeline.ConsentWasCalled = false
		a.NoError(ti.mockPipeline.Login("bob"))
		ti.mockPipeline.ConsentResponse = models_messages.NewConsentResponse()
		ti.mockPipeline.ConsentResponse.ScopesValuesConsented = []string{"openid", "api2"}
		ti.mockPipeline.ConsentResponse.RememberConsent = remember
		ti.mockPipeline.BrowserClient.AllowAutoRedirect = true
		ti.mockPipeline.BrowserClient.StopRedirectingAfter = 2

		routePath, err := ti.mockPipeline.CreateAuthorizeUrl(
			&integration_common.AuthorizeUrl{
				ClientId:     "client2",
				ResponseType: "id_token token",
				Scope:        "openid api2",
				RedirectUri:  "https://client2/callback",
				State:        "123_state",
				Nonce:        "123_nonce",
				Extra:        extra,
			},
		)
		a.NoError(err)
		response, err := ti.mockPipeline.BrowserClient.Get(routePath.String())
		a.NoError(err)
		a.True(ti.mockPipeline.ConsentWasCalled)
		a.Equal(http.StatusFound, response.StatusCode)
		a.True(strings.HasPrefix(response.Header.Get("Location"), "https://client2/callback"), response.Header.Get("Location"))
	}
	assertCallbackSuccess := func(a *require.Assertions, response *http.Response) {
		location := response.Header.Get("Location")
		a.True(strings.HasPrefix(location, "https://client2/callback"), location)
		u, err := url.Parse(location)
		a.NoError(err)
		fragments, _ := url.ParseQuery(u.Fragment)
		a.Empty(fragments.Get("error"))
		a.NotEmpty(fragments.Get("id_token"))
		a.Equal("123_state", fragments.Get("state"))
		a.ElementsMatch([]string{"openid", "api2"}, strings.Split(fragments.Get("scope"), " "))
	}

	t.Run("covered request skips consent page", func(t *testing.T) {
		a := require.New(t)
		ti := newConsentTests()
		consentFirst(a, ti, true, nil)

		response := authorize(a, ti, "openid api2", nil)
		a.False(ti.mockPipeline.ConsentWasCalled)
		assertCallbackSuccess(a, response)
	})
	t.Run("covered request with prompt=none succeeds", func(t *testing.T) {
		a := require.New(t)
		ti := newConsentTests()
		consentFirst(a, ti, true, nil)

		response := authorize(a, ti, "openid api2", url.Values{"prompt": {"none"}})
		a.False(ti.mockPipeline.ConsentWasCalled)
		assertCallbackSuccess(a, response)
	})
	t.Run("request exceeding remembered scopes shows consent page", func(t *testing.T) {
		a := require.New(t)
		ti := newConsentTests()
		consentFirst(a, ti, true, nil)

		response := authorize(a, ti, "openid profile", nil)
		location := response.Header.Get("Location")
		a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"), location)
	})
	t.Run("consenting without remember removes remembered consent", func(t *testing.T) {
		a := require.New(t)
		ti := newConsentTests()
		consentFirst(a, ti, true, nil)
		consentFirst(a, ti, false, url.Values{"prompt": {"consent"}})

		response := authorize(a, ti, "openid api2", nil)
		location := response.Header.Get("Location")
		a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"), location)
		_, err := ti.mockPipeline.BrowserClient.Get(location)
		a.NoError(err)
		a.True(ti.mockPipeline.ConsentWasCalled)
	})
	t.Run("consent not remembered shows consent page again", func(t *testing.T) {
		a := require.New(t)
		ti := newConsentTests()
		consentFirst(a, ti, false, nil)

		response := authorize(a, ti, "openid api2", nil)
		location := response.Header.Get("Location")
		a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"), location)
	})
}
