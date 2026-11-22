// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package results

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket"
	validators_models "github.com/gonewx/wicket/validators/models"
	"github.com/stretchr/testify/require"
)

// requireInlineHashInCsp recomputes the hash of the inline block for tag
// from the rendered body and asserts that it is listed, quoted, among the
// sources of directive in both CSP headers.
func requireInlineHashInCsp(t *testing.T, writer *httptest.ResponseRecorder, tag string, directive string) {
	t.Helper()
	a := require.New(t)

	hash, ok := inlineBlockHash(writer.Body.String(), tag)
	a.True(ok, "no inline <%s> block found in the rendered body", tag)

	for _, name := range []string{"Content-Security-Policy", "X-Content-Security-Policy"} {
		header := writer.Header().Get(name)
		a.NotEmpty(header, "%s header missing", name)
		a.Contains(parseCsp(header)[directive], "'"+hash+"'",
			"%s %s does not allow the rendered inline <%s> block", name, directive, tag)
	}
}

func TestCspInlineHashGuardFormPost(t *testing.T) {
	tc := newAuthorizeResultTests()

	tc.response.Request = validators_models.NewValidatedAuthorizeRequest()
	tc.response.Request.ClientId = "client"
	tc.response.Request.ResponseMode = wicket.ResponseModesFormPost
	tc.response.Request.RedirectUri = "http://client/callback"
	tc.response.Request.State = "state"

	require.NoError(t, tc.subject.Execute(tc.writer, tc.httpRequest))
	require.Equal(t, http.StatusOK, tc.writer.Code)

	requireInlineHashInCsp(t, tc.writer, "script", "script-src")
}

func TestCspInlineHashGuardCheckSession(t *testing.T) {
	test := newCheckSessionResultTests()

	require.NoError(t, test.subject.Execute(test.writer, test.httpRequest))
	require.Equal(t, http.StatusOK, test.writer.Code)

	requireInlineHashInCsp(t, test.writer, "script", "script-src")
}

func TestCspInlineHashGuardEndSessionCallback(t *testing.T) {
	test := newEndSessionCallbackResultTests()
	test.validationResult.Error = nil
	test.validationResult.FrontChannelLogoutUrls = []string{"http://foo.com", "http://bar.com"}

	request := httptest.NewRequest(http.MethodGet, "https://server", nil)

	require.NoError(t, test.subject.Execute(test.writer, request))
	require.Equal(t, http.StatusOK, test.writer.Code)

	requireInlineHashInCsp(t, test.writer, "style", "style-src")
}
