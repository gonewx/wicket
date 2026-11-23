// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/dp"
	models_messages "github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/stretchr/testify/require"
)

// consentAnswerCallback drives client2 through the consent page with a granted
// answer and returns the callback URL and the consent cookie the page wrote,
// without following the callback yet.
func consentAnswerCallback(a *require.Assertions, ti *ConsentTests) (string, *http.Cookie) {
	a.NoError(ti.mockPipeline.Login("bob"))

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
	a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"), location)

	response, err = ti.mockPipeline.BrowserClient.Get(location)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	written := consentMessageSetCookie(response)
	a.NotNil(written)
	location = response.Header.Get("Location")
	a.True(strings.HasPrefix(location, "/connect/authorize/callback"), location)

	return ti.mockPipeline.TestServer.URL + location, written
}

// backdateConsentAnswer rewrites the consent cookie in the browser jar so the
// answer it carries was created age ago, protected as the server protects it.
func backdateConsentAnswer(a *require.Assertions, ti *ConsentTests, name string, age time.Duration) {
	pipeline := ti.mockPipeline
	server, err := url.Parse(pipeline.TestServer.URL)
	a.NoError(err)
	cookie := pipeline.BrowserClient.GetCookie(pipeline.TestServer.URL, name)
	a.NotNil(cookie)

	protector := godi.GetRequired[dp.DataProtectionProvider](pipeline.Root).
		Create(fmt.Sprintf("%T", (*models_messages.ConsentResponse)(nil)))
	plain, err := protector.Unprotect([]byte(cookie.Value))
	a.NoError(err)
	message := models_messages.Message[*models_messages.ConsentResponse]{}
	a.NoError(json.Unmarshal(plain, &message))
	a.NotNil(message.Data)
	a.NotZero(message.Created)

	now := godi.GetRequired[services.SystemClock](pipeline.Root).Now()
	message.Created = now.Add(-age).Unix()
	plain, err = json.Marshal(&message)
	a.NoError(err)
	pipeline.BrowserClient.Jar.SetCookies(server, []*http.Cookie{{
		Name:  name,
		Value: string(protector.Protect(plain)),
		Path:  "/",
	}})
}

// A consent answer within the lifetime completes the authorize request.
func TestConsent_answer_within_lifetime_should_reach_client(t *testing.T) {
	a := require.New(t)
	ti := newConsentTests()
	ti.mockPipeline.Options.UserInteraction.ConsentAnswerLifetime = time.Minute

	callbackUrl, _ := consentAnswerCallback(a, ti)

	response, err := ti.mockPipeline.BrowserClient.Get(callbackUrl)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	a.True(strings.HasPrefix(response.Header.Get("Location"), "https://client2/callback"), response.Header.Get("Location"))
}

// DW-127: a consent answer past the lifetime is discarded and the request
// returns to the consent page as if no answer had been given.
func TestConsent_answer_past_lifetime_should_return_to_consent_page(t *testing.T) {
	a := require.New(t)
	ti := newConsentTests()
	ti.mockPipeline.Options.UserInteraction.ConsentAnswerLifetime = time.Minute

	callbackUrl, written := consentAnswerCallback(a, ti)
	backdateConsentAnswer(a, ti, written.Name, 2*time.Minute)

	response, err := ti.mockPipeline.BrowserClient.Get(callbackUrl)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	location := response.Header.Get("Location")
	a.False(strings.HasPrefix(location, "https://client2/callback"), location)
	a.True(strings.HasPrefix(location, ti.mockPipeline.TestServer.URL+"/consent"), location)
	cleared := consentMessageSetCookie(response)
	a.NotNil(cleared)
	a.Equal(written.Name, cleared.Name)
	a.True(cleared.Expires.Before(time.Now()), "callback Set-Cookie must delete the expired consent message cookie")
}

// Without a lifetime an old consent answer is still applied.
func TestConsent_answer_without_lifetime_should_not_expire(t *testing.T) {
	a := require.New(t)
	ti := newConsentTests()
	a.Zero(ti.mockPipeline.Options.UserInteraction.ConsentAnswerLifetime)

	callbackUrl, written := consentAnswerCallback(a, ti)
	backdateConsentAnswer(a, ti, written.Name, 2*time.Minute)

	response, err := ti.mockPipeline.BrowserClient.Get(callbackUrl)
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)
	a.True(strings.HasPrefix(response.Header.Get("Location"), "https://client2/callback"), response.Header.Get("Location"))
}
