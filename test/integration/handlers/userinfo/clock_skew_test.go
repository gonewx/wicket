// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package userinfo

import (
	"net/http"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func TestUserInfoToleratesTheClockOfTheIssuer(t *testing.T) {
	var signer *integration_common.TokenSigner
	pipeline := newUserInfoPipelineWith(t, func(p *integration_common.WicketPipeline) {
		signer = p.AddTokenSigner(t, jwa.RS256())
	})
	issued := passwordToken(t, pipeline)

	for _, tc := range integration_common.ClockSkewCases() {
		t.Run(tc.Name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, pipeline.TestServer.URL+integration_common.UserInfoEndpoint, nil)
			require.NoError(t, err)
			request.Header.Set("Authorization", "Bearer "+signer.Resign(t, issued, tc.Changes(time.Now().Unix())))
			response, err := pipeline.BackChannelClient.Do(request)
			require.NoError(t, err)
			_ = response.Body.Close()
			want := http.StatusOK
			if !tc.Accepted {
				want = http.StatusUnauthorized
			}
			require.Equal(t, want, response.StatusCode)
		})
	}
}
