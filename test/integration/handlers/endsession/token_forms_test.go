// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package endsession

import (
	"net/http"
	urlpkg "net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// logOutWith sends the browser with hint and reports whether the logout page
// gets a logout message, which it does for a valid hint only.
func logOutWith(t *testing.T, pipeline *integration_common.WicketPipeline, hint string) bool {
	t.Helper()
	response, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline, urlpkg.Values{
		"id_token_hint": {hint}, "post_logout_redirect_uri": {signoutCallback}}.Encode()))
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusFound, response.StatusCode)
	location, err := urlpkg.Parse(response.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, wicket.UIConstantsDefaultRoutePathsLogout, location.Path)
	return location.Query().Has(pipeline.Options.UserInteraction.LogoutIdParameter)
}

// The user reaches the logout page with every hint, also while the token
// validator of the host fails.
func TestFormsOfALogoutHint(t *testing.T) {
	for _, host := range integration_common.HostTokenValidatorCases() {
		t.Run(host.Name, func(t *testing.T) {
			pipeline := integration_common.NewWicketPipeline()
			log := host.Configure(pipeline)
			configureEndSessionPipeline(t, pipeline)
			t.Cleanup(pipeline.TestServer.Close)
			require.NoError(t, pipeline.Login("bob"))
			issued, key := issueIdentityToken(t, pipeline, "client1"), pipeline.ServerTokenKey(t)
			pipeline.BrowserClient.AllowAutoRedirect = false
			for _, form := range integration_common.TokenForms() {
				hint, accepted := form.Of(key, issued), form.Verdict == integration_common.TokenAccepted
				log.Take()
				if valid := logOutWith(t, pipeline, hint); valid != (accepted && !host.Fails) {
					t.Errorf("%s: valid %v", form.Name, valid)
				}
				if text := log.Take(); accepted && host.Fails {
					require.Equal(t, 1, strings.Count(text, "level=ERROR"), "%s: %s", form.Name, text)
					require.Contains(t, text, "custom token validator failed")
				} else {
					form.Verdict.RequireLogged(t, text, "JWT token validation error", hint)
				}
				host.RequireCalls(t, form.Name, accepted)
			}
		})
	}
}

// This endpoint ignores white space around a hint, which must not hide a crit
// header.
func TestWhiteSpaceAroundALogoutHint(t *testing.T) {
	pipeline := newEndSessionPipeline(t)
	t.Cleanup(pipeline.TestServer.Close)
	require.NoError(t, pipeline.Login("bob"))
	issued, key := issueIdentityToken(t, pipeline, "client1"), pipeline.ServerTokenKey(t)
	pipeline.BrowserClient.AllowAutoRedirect = false
	for _, form := range integration_common.TokenForms() {
		if form.Verdict != integration_common.TokenWithCrit && form.Verdict != integration_common.TokenWithOtherContent && form.Name != "as it is" {
			continue
		}
		for _, space := range integration_common.WhiteSpaces() {
			if valid := logOutWith(t, pipeline, space.In(form.Of(key, issued))); valid != (form.Verdict == integration_common.TokenAccepted) {
				t.Errorf("%s, %s: valid %v", form.Name, space.Name, valid)
			}
		}
	}
}
