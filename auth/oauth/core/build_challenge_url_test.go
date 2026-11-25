// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/stretchr/testify/require"
)

// TestOAuthBuildChallengeUrlPkceNilItems builds a PKCE challenge URL from
// properties whose Items is nil: the code verifier is stored in them and
// matches the code_challenge of the URL (DW-576).
func TestOAuthBuildChallengeUrlPkceNilItems(t *testing.T) {
	t.Parallel()

	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	h := newEventErrorsOAuthHandler(t, oauthcore.NewEvents[*oauthcore.Options](), nil, request, httptest.NewRecorder())
	h.Options.SetUsePkce(true)

	properties := &auth.Properties{}
	challengeUrl, err := h.BuildChallengeUrl(properties, "http://example.com/signin-oauth")
	require.NoError(t, err)

	verifier := properties.Items[oauth.CodeVerifierKey]
	require.NotEmpty(t, verifier)

	parsed, err := url.Parse(challengeUrl)
	require.NoError(t, err)
	q := parsed.Query()
	sum := sha256.Sum256([]byte(verifier))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), q.Get(oauth.CodeChallengeKey))
	require.Equal(t, oauth.CodeChallengeMethodS256, q.Get(oauth.CodeChallengeMethodKey))
}
