// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package userinfo

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func userInfoStatus(t *testing.T, pipeline *integration_common.WicketPipeline, authorization string) int {
	t.Helper()

	request, err := http.NewRequest(http.MethodGet, pipeline.TestServer.URL+integration_common.UserInfoEndpoint, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", authorization)

	response, err := pipeline.BackChannelClient.Do(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	return response.StatusCode
}

// RFC 9110 §11.1: the Bearer scheme name is matched case-insensitively;
// §11.4: one or more spaces separate it from the token.
func TestUserInfoBearerSchemeIsCaseInsensitive(t *testing.T) {
	pipeline := newUserInfoPipeline(t)
	token := passwordToken(t, pipeline)

	for _, prefix := range []string{"bearer ", "BEARER ", "Bearer   "} {
		t.Run(prefix, func(t *testing.T) {
			require.Equal(t, http.StatusOK, userInfoStatus(t, pipeline, prefix+token))
		})
	}
}

// A scheme separated from a valid token only by a tab is not read as the
// Bearer scheme: the separator must be a space.
func TestUserInfoBearerSchemeRequiresSpace(t *testing.T) {
	pipeline := newUserInfoPipeline(t)
	token := passwordToken(t, pipeline)

	require.Equal(t, http.StatusUnauthorized, userInfoStatus(t, pipeline, "Bearer\t"+token))
}
