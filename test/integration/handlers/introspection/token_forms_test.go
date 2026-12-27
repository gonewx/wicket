// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package introspection

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// isActive introspects token and returns the status and the active member.
func isActive(t *testing.T, pipeline *integration_common.WicketPipeline, token string) (int, bool) {
	t.Helper()
	response, body := introspect(t, pipeline, "api1", "secret", url.Values{"token": {token}})
	return response.StatusCode, gjson.Get(body, "active").Bool()
}

// A token is refused for its form whatever the host does about tokens, and the
// host never sees it: a failure of the host cannot be brought about with it.
func TestFormsOfAnIntrospectedToken(t *testing.T) {
	for _, host := range integration_common.HostTokenValidatorCases() {
		t.Run(host.Name, func(t *testing.T) {
			var log *integration_common.LogText
			pipeline := newIntrospectionPipelineWith(t, func(p *integration_common.WicketPipeline) { log = host.Configure(p) })
			t.Cleanup(pipeline.TestServer.Close)
			issued, key := clientCredentialsToken(t, pipeline, "client1", "api1"), pipeline.ServerTokenKey(t)
			for _, form := range integration_common.TokenForms() {
				token, accepted := form.Of(key, issued), form.Verdict == integration_common.TokenAccepted
				log.Take()
				status, active := isActive(t, pipeline, token)
				if accepted && host.Fails {
					require.Equal(t, http.StatusInternalServerError, status, form.Name)
				} else {
					require.Equal(t, http.StatusOK, status, form.Name)
					if active != accepted {
						t.Errorf("%s: active %v", form.Name, active)
					}
					form.Verdict.RequireLogged(t, log.Take(), "JWT token validation error", token)
				}
				host.RequireCalls(t, form.Name, accepted)
			}
		})
	}
}

func TestWhiteSpaceAroundAnIntrospectedToken(t *testing.T) {
	pipeline := newIntrospectionPipeline(t)
	t.Cleanup(pipeline.TestServer.Close)
	issued, key := clientCredentialsToken(t, pipeline, "client1", "api1"), pipeline.ServerTokenKey(t)
	for _, form := range integration_common.TokenForms() {
		if form.Verdict != integration_common.TokenWithCrit && form.Verdict != integration_common.TokenWithOtherContent && form.Name != "as it is" {
			continue
		}
		for _, space := range integration_common.WhiteSpaces() {
			want := form.Verdict == integration_common.TokenAccepted && space.Break
			if _, active := isActive(t, pipeline, space.In(form.Of(key, issued))); active != want {
				t.Errorf("%s, %s: active %v", form.Name, space.Name, active)
			}
		}
	}
}

// A reference token has no form to check, and a token that expired is refused
// for that.
func TestFormIsNotTheReasonForOtherTokens(t *testing.T) {
	host := integration_common.HostTokenValidatorCases()[1]
	var log *integration_common.LogText
	pipeline := newIntrospectionPipelineWith(t, func(p *integration_common.WicketPipeline) {
		log = host.Configure(p)
		p.Clients[1].AccessTokenType = wicket.AccessTokenTypeReference
	})
	t.Cleanup(pipeline.TestServer.Close)

	reference := clientCredentialsToken(t, pipeline, "client2", "api1")
	require.NotContains(t, reference, ".")
	log.Take()
	_, active := isActive(t, pipeline, reference)
	require.True(t, active)
	require.NotContains(t, log.Take(), "JWT token validation error")
	host.RequireCalls(t, "a reference token", true)

	key := pipeline.ServerTokenKey(t)
	expired := key.SignWith(clientCredentialsToken(t, pipeline, "client1", "api1"), map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})
	for _, form := range integration_common.TokenForms() {
		if form.Verdict == integration_common.TokenAccepted || form.Verdict == integration_common.TokenWithCrit {
			log.Take()
			_, active := isActive(t, pipeline, form.Of(key, expired))
			require.False(t, active, form.Name)
			text := log.Take()
			require.Contains(t, text, "JWT token validation expired error", form.Name)
			require.NotContains(t, text, "crit header", form.Name)
		}
	}
	host.RequireCalls(t, "an expired token", false)
}
