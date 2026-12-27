// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package introspection

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func TestIntrospectionToleratesTheClockOfTheIssuer(t *testing.T) {
	var signer *integration_common.TokenSigner
	pipeline := newIntrospectionPipelineWith(t, func(p *integration_common.WicketPipeline) {
		signer = p.AddTokenSigner(t, jwa.RS256())
	})
	issued := clientCredentialsToken(t, pipeline, "client1", "api1")

	for _, tc := range integration_common.ClockSkewCases() {
		t.Run(tc.Name, func(t *testing.T) {
			token := signer.Resign(t, issued, tc.Changes(time.Now().Unix()))
			response, body := introspect(t, pipeline, "api1", "secret", url.Values{"token": {token}})
			require.Equal(t, http.StatusOK, response.StatusCode)
			require.Equal(t, tc.Accepted, gjson.Get(body, "active").Bool(), body)
		})
	}
}
