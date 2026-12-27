// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package endsession

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	urlpkg "net/url"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// resignIdentityToken copies the claims of a genuine identity token, lets
// mutate adjust them and signs the result with key under kid.
func resignIdentityToken(t *testing.T, idToken string, key any, kid string, mutate func(jwt.Token)) string {
	t.Helper()

	token, err := jwt.ParseInsecure([]byte(idToken))
	require.NoError(t, err)
	if mutate != nil {
		mutate(token)
	}

	signingKey, err := jwk.Import(key)
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signingKey, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

// forgedIdentityTokenHint returns bob's identity token for clientId signed
// with a key the server does not know: issuer, audience, subject and lifetime
// are genuine, only the signature is not.
func forgedIdentityTokenHint(t *testing.T, pipeline *integration_common.WicketPipeline, clientId string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return resignIdentityToken(t, issueIdentityToken(t, pipeline, clientId), key, "forged-kid", nil)
}

// expiredIdentityTokenHint returns bob's identity token for clientId, signed
// with the server's own signing credential but expired an hour ago.
func expiredIdentityTokenHint(t *testing.T, pipeline *integration_common.WicketPipeline, clientId string) string {
	t.Helper()

	require.NotEmpty(t, pipeline.SigningCredentialStores)
	credential, err := pipeline.SigningCredentialStores[0].GetSigningCredentials(context.Background())
	require.NoError(t, err)
	require.Equal(t, jwa.RS256().String(), credential.Algorithm)

	past := time.Now().Add(-2 * time.Hour)
	return resignIdentityToken(t, issueIdentityToken(t, pipeline, clientId), credential.Key, credential.Kid, func(token jwt.Token) {
		require.NoError(t, token.Set(jwt.IssuedAtKey, past))
		require.NoError(t, token.Set(jwt.NotBeforeKey, past))
		require.NoError(t, token.Set(jwt.ExpirationKey, past.Add(5*time.Minute)))
	})
}

func TestForgedIdTokenHintIsRejected(t *testing.T) {
	a := require.New(t)

	pipeline := newEndSessionPipeline(t)

	a.NoError(pipeline.Login("bob"))
	idToken := forgedIdentityTokenHint(t, pipeline, "client1")

	pipeline.BrowserClient.AllowAutoRedirect = false
	response, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline,
		"id_token_hint="+idToken+"&post_logout_redirect_uri=https://client1/signout-callback&state=foo"))
	a.NoError(err)
	a.Equal(http.StatusFound, response.StatusCode)

	location := resolveLocation(t, pipeline, response.Header.Get("Location"))
	parsed, err := urlpkg.Parse(location)
	a.NoError(err)
	a.Equal(wicket.UIConstantsDefaultRoutePathsLogout, parsed.Path)
	a.False(parsed.Query().Has(pipeline.Options.UserInteraction.LogoutIdParameter),
		"an invalid end session request must not carry a logout id: %s", location)

	pipeline.BrowserClient.AllowAutoRedirect = true
	_, err = pipeline.BrowserClient.Get(location)
	a.NoError(err)

	a.True(pipeline.LogoutWasCalled)
	a.NotNil(pipeline.LogoutRequest)
	a.True(pipeline.LogoutRequest.ShowSignoutPrompt())
	a.Empty(pipeline.LogoutRequest.ClientId)
	a.Empty(pipeline.LogoutRequest.PostLogoutRedirectUri)
}

func TestExpiredIdTokenHintIsStillAccepted(t *testing.T) {
	a := require.New(t)

	pipeline := newEndSessionPipeline(t)

	a.NoError(pipeline.Login("bob"))
	idToken := expiredIdentityTokenHint(t, pipeline, "client1")

	_, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline,
		"id_token_hint="+idToken+"&post_logout_redirect_uri=https://client1/signout-callback"))
	a.NoError(err)

	a.True(pipeline.LogoutWasCalled)
	a.NotNil(pipeline.LogoutRequest)
	a.Equal("client1", pipeline.LogoutRequest.ClientId)
	a.Equal("https://client1/signout-callback", pipeline.LogoutRequest.PostLogoutRedirectUri)
	a.False(pipeline.LogoutRequest.ShowSignoutPrompt())
}

func TestExpiredIdTokenHintForAnotherUserIsRejected(t *testing.T) {
	a := require.New(t)

	pipeline := newEndSessionPipeline(t)
	pipeline.Users = append(pipeline.Users, func() *test.TestUser {
		user := test.NewTestUser()
		user.SubjectId = "alice"
		user.Username = "alice"
		return user
	}())

	a.NoError(pipeline.Login("bob"))
	idToken := expiredIdentityTokenHint(t, pipeline, "client1")

	a.NoError(pipeline.Login("alice"))

	_, err := pipeline.BrowserClient.Get(endSessionUrl(t, pipeline,
		"id_token_hint="+idToken+"&post_logout_redirect_uri=https://client1/signout-callback"))
	a.NoError(err)

	// The expired hint now carries its claims, so the subject check applies.
	a.True(pipeline.LogoutWasCalled)
	a.NotNil(pipeline.LogoutRequest)
	a.Empty(pipeline.LogoutRequest.ClientId)
	a.Empty(pipeline.LogoutRequest.PostLogoutRedirectUri)
	a.True(pipeline.LogoutRequest.ShowSignoutPrompt())
}
