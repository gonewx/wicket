// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package checksession

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func newCheckSessionPipeline(t testing.TB) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.Start(t)
	return pipeline
}

func TestCheckSessionEndpointResponds(t *testing.T) {
	a := require.New(t)

	pipeline := newCheckSessionPipeline(t)

	response, err := pipeline.BackChannelClient.Get(pipeline.TestServer.URL + integration_common.CheckSessionEndpoint)

	a.NoError(err)
	a.NotNil(response)
	a.NotEqual(http.StatusNotFound, response.StatusCode)
}

func TestCheckSessionEndpointServesTheSessionIframeDocument(t *testing.T) {
	a := require.New(t)

	pipeline := newCheckSessionPipeline(t)
	pipeline.Options.ServerSideSessions.Enabled = true

	response, err := pipeline.BackChannelClient.Get(pipeline.TestServer.URL + integration_common.CheckSessionEndpoint)

	a.NoError(err)
	a.Equal(http.StatusOK, response.StatusCode)

	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	a.NoError(err)
	a.Equal("text/html", mediaType)

	body, err := io.ReadAll(response.Body)
	a.NoError(err)
	a.True(contains(string(body), pipeline.Options.Authentication.CheckSessionCookieName+".state"),
		"the page names the state cookie")

	pipeline.Options.ServerSideSessions.Enabled = false
	response, err = pipeline.BackChannelClient.Get(pipeline.TestServer.URL + integration_common.CheckSessionEndpoint)
	a.NoError(err)
	a.Equal(http.StatusOK, response.StatusCode)
	body, err = io.ReadAll(response.Body)
	a.NoError(err)
	a.False(contains(string(body), pipeline.Options.Authentication.CheckSessionCookieName),
		"without sessions there is no cookie to name")
}

// contains tells whether page has part; a failure then does not print a page.
func contains(page, part string) bool { return strings.Contains(page, part) }
