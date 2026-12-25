// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/oidcverify"
)

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

func readJson(t *testing.T, response *http.Response) map[string]any {
	t.Helper()
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode, string(raw))
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body), string(raw))
	return body
}

// The example serves a whole code flow: login page, code, tokens that verify
// against the published keys, userinfo, introspection, refresh and logout.
func TestQuickstartServesTheCodeFlow(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	issuer := "http://" + server.Listener.Addr().String()
	handler, closeServer, err := newHandler(issuer)
	require.NoError(t, err)
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(func() {
		server.Close()
		require.NoError(t, closeServer())
	})

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), redirectUri) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	tokenRequest := func(form url.Values) map[string]any {
		request, err := http.NewRequest(http.MethodPost, issuer+"/connect/token", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(clientId, clientSecret)
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		return readJson(t, response)
	}

	const verifier = "quickstart-verifier-quickstart-verifier-quickstart"
	challenge := sha256.Sum256([]byte(verifier))
	authorize := issuer + "/connect/authorize?" + url.Values{
		"client_id": {clientId}, "response_type": {"code"}, "redirect_uri": {redirectUri},
		"scope": {"openid profile api offline_access"}, "state": {"s"}, "nonce": {"n"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode()

	page, err := browser.Get(authorize)
	require.NoError(t, err)
	_ = page.Body.Close()
	require.Equal(t, loginPath, page.Request.URL.Path, "an anonymous user lands on the login page")

	refused, err := browser.PostForm(page.Request.URL.String(), url.Values{"username": {"alice"}, "password": {"wrong"}})
	require.NoError(t, err)
	_ = refused.Body.Close()
	require.Equal(t, http.StatusUnauthorized, refused.StatusCode)

	answer, err := browser.PostForm(page.Request.URL.String(), url.Values{"username": {"alice"}, "password": {"alice"}})
	require.NoError(t, err)
	_ = answer.Body.Close()
	require.Equal(t, consentPath, answer.Request.URL.Path, "the client requires consent")
	answer, err = browser.PostForm(answer.Request.URL.String(), url.Values{"answer": {"allow"}})
	require.NoError(t, err)
	_ = answer.Body.Close()
	callback, err := url.Parse(answer.Header.Get("Location"))
	require.NoError(t, err)
	require.NotEmpty(t, callback.Query().Get("code"), "callback %s", callback)

	issued := tokenRequest(url.Values{
		"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")},
		"redirect_uri": {redirectUri}, "code_verifier": {verifier},
	})
	accessToken, _ := issued["access_token"].(string)
	require.NotEmpty(t, accessToken)

	discovery, err := http.Get(issuer + "/.well-known/openid-configuration")
	require.NoError(t, err)
	jwksUri, _ := readJson(t, discovery)["jwks_uri"].(string)
	idTokens, err := oidcverify.NewVerifier(context.Background(), oidcverify.ProviderConfig{Issuer: issuer, Audience: clientId, JWKSURI: jwksUri}, wallClock{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = idTokens.(io.Closer).Close() })
	idToken, _ := issued["id_token"].(string)
	verified, err := idTokens.VerifyWithNonce(context.Background(), idToken, "n")
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodGet, issuer+"/connect/userinfo", nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	require.Equal(t, verified.Subject, readJson(t, response)["sub"])

	request, err = http.NewRequest(http.MethodPost, issuer+"/connect/introspect", strings.NewReader(url.Values{"token": {accessToken}}.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(apiName, apiSecret)
	response, err = http.DefaultClient.Do(request)
	require.NoError(t, err)
	require.Equal(t, true, readJson(t, response)["active"])

	refreshToken, _ := issued["refresh_token"].(string)
	require.NotEmpty(t, tokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})["access_token"])

	signedOut, err := browser.PostForm(issuer+logoutPath, nil)
	require.NoError(t, err)
	_ = signedOut.Body.Close()
	page, err = browser.Get(authorize + "&prompt=login")
	require.NoError(t, err)
	_ = page.Body.Close()
	require.Equal(t, loginPath, page.Request.URL.Path, "the user has to sign in again after the logout")
	answer, err = browser.PostForm(page.Request.URL.String(), url.Values{"username": {"alice"}, "password": {"alice"}})
	require.NoError(t, err)
	_ = answer.Body.Close()
	require.Equal(t, consentPath, answer.Request.URL.Path, "the login counts for prompt=login")
}

// handlerTransport answers requests with a handler of this process.
type handlerTransport struct{ handler http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	served := r.Clone(r.Context())
	served.RequestURI = r.URL.RequestURI()
	served.Host = r.URL.Host
	if served.Body == nil {
		served.Body = http.NoBody
	}
	recorder := httptest.NewRecorder()
	t.handler.ServeHTTP(recorder, served)
	response := recorder.Result()
	response.Request = r
	return response, nil
}

// A client that asks for a new login gets a code once the user has logged in
// again, and not from a user who only comes back.
func TestQuickstartLogsTheUserInAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const issuer = "http://quickstart.test"
		handler, closeServer, err := newHandler(issuer)
		require.NoError(t, err)
		defer func() { require.NoError(t, closeServer()) }()
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		browser := &http.Client{Jar: jar, Transport: handlerTransport{handler}, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(r.URL.String(), redirectUri) {
				return http.ErrUseLastResponse
			}
			return nil
		}}
		finish := func(answer *http.Response, err error) *http.Response {
			require.NoError(t, err)
			_ = answer.Body.Close()
			return answer
		}
		challenge := sha256.Sum256([]byte("quickstart-verifier-quickstart-verifier-quickstart"))
		request := url.Values{
			"client_id": {clientId}, "response_type": {"code"}, "redirect_uri": {redirectUri},
			"scope": {"openid"}, "state": {"s"}, "nonce": {"n"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		}
		credentials := url.Values{"username": {"alice"}, "password": {"alice"}}
		answered := func(answer *http.Response) url.Values {
			if answer.Request.URL.Path == consentPath {
				answer = finish(browser.PostForm(answer.Request.URL.String(), url.Values{"answer": {"allow"}}))
			}
			location, err := url.Parse(answer.Header.Get("Location"))
			require.NoError(t, err)
			return location.Query()
		}

		page := finish(browser.Get(issuer + "/connect/authorize?" + request.Encode()))
		require.Equal(t, loginPath, page.Request.URL.Path)
		require.NotEmpty(t, answered(finish(browser.PostForm(page.Request.URL.String(), credentials))).Get("code"))

		for _, extra := range []url.Values{{"prompt": {"login"}}, {"max_age": {"0"}}} {
			time.Sleep(10 * time.Minute)
			target := issuer + "/connect/authorize?" + request.Encode() + "&" + extra.Encode()
			page = finish(browser.Get(target))
			require.Equal(t, loginPath, page.Request.URL.Path, extra.Encode())
			back := issuer + page.Request.URL.Query().Get(returnUrlParameter)
			require.Equal(t, "login_required", answered(finish(browser.Get(back))).Get("error"), extra.Encode())

			page = finish(browser.Get(target))
			require.NotEmpty(t, answered(finish(browser.PostForm(page.Request.URL.String(), credentials))).Get("code"), extra.Encode())
		}
	})
}
