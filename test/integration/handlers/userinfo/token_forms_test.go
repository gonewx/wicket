// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package userinfo

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// tokenPlaces are the places of a request that carry the access token.
var tokenPlaces = map[string]func(t *testing.T, pipeline *integration_common.WicketPipeline, token string) *http.Response{
	"header": func(t *testing.T, pipeline *integration_common.WicketPipeline, token string) *http.Response {
		response, _ := getUserInfo(t, pipeline, token)
		return response
	},
	"form": func(t *testing.T, pipeline *integration_common.WicketPipeline, token string) *http.Response {
		response, err := pipeline.BackChannelClient.PostForm(pipeline.TestServer.URL+integration_common.UserInfoEndpoint, url.Values{"access_token": {token}})
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		return response
	},
}

// A token is refused for its form whatever the host does about tokens, and the
// host never sees it: a failure of the host cannot be brought about with it.
func TestFormsOfAnAccessToken(t *testing.T) {
	for _, host := range integration_common.HostTokenValidatorCases() {
		for place, send := range tokenPlaces {
			t.Run(host.Name+"/"+place, func(t *testing.T) {
				var log *integration_common.LogText
				pipeline := newUserInfoPipelineWith(t, func(p *integration_common.WicketPipeline) { log = host.Configure(p) })
				t.Cleanup(pipeline.TestServer.Close)
				issued, key := passwordToken(t, pipeline), pipeline.ServerTokenKey(t)
				for _, form := range integration_common.TokenForms() {
					token, accepted := form.Of(key, issued), form.Verdict == integration_common.TokenAccepted
					log.Take()
					response := send(t, pipeline, token)
					switch {
					case accepted && host.Fails:
						require.Equal(t, http.StatusInternalServerError, response.StatusCode, form.Name)
					case accepted:
						require.Equal(t, http.StatusOK, response.StatusCode, form.Name)
					default:
						if response.StatusCode != http.StatusUnauthorized || response.Header.Get("WWW-Authenticate") != `Bearer realm="wicket", error="invalid_token"` {
							t.Errorf("%s: %d %q", form.Name, response.StatusCode, response.Header.Get("WWW-Authenticate"))
						}
						form.Verdict.RequireLogged(t, log.Take(), "JWT token validation error", token)
					}
					host.RequireCalls(t, form.Name, accepted)
				}
			})
		}
	}
}

func TestWhiteSpaceAroundAnAccessToken(t *testing.T) {
	pipeline := newUserInfoPipeline(t)
	t.Cleanup(pipeline.TestServer.Close)
	issued, key := passwordToken(t, pipeline), pipeline.ServerTokenKey(t)
	for place, send := range tokenPlaces {
		for _, form := range integration_common.TokenForms() {
			if form.Verdict != integration_common.TokenWithCrit && form.Verdict != integration_common.TokenWithOtherContent && form.Name != "as it is" {
				continue
			}
			for _, space := range integration_common.WhiteSpaces() {
				if place == "header" && space.Break {
					continue // A header field cannot hold one.
				}
				want := http.StatusUnauthorized
				if form.Verdict == integration_common.TokenAccepted && (place == "header" || space.Break) {
					want = http.StatusOK
				}
				if response := send(t, pipeline, space.In(form.Of(key, issued))); response.StatusCode != want {
					t.Errorf("%s, %s, %s: %d, want %d", place, form.Name, space.Name, response.StatusCode, want)
				}
			}
		}
	}
}
