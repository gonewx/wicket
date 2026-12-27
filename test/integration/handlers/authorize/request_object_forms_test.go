// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// A request that waits at the login page while the server is upgraded is
// checked again when it returns. replace stands for such a request: it puts an
// object into it that the former version accepted.
func TestFormsOfARequestObjectAfterTheLogin(t *testing.T) {
	t.Parallel()
	enter := map[requestForm]func(s *loginScene, object string) (entered step, replace func(object string) (returnUrl string)){
		formValue: func(s *loginScene, object string) (step, func(string) string) {
			entered := s.open("/" + wicket.ProtocolRoutePathsAuthorize + "?" + url.Values{
				wicket.AuthorizeRequestClientId:     {sceneClient},
				wicket.AuthorizeRequestResponseType: {wicket.ResponseTypesCode},
				wicket.AuthorizeRequestRequest:      {object},
			}.Encode())
			return entered, func(object string) string {
				return s.changed(entered.returnUrl, func(values url.Values) {
					require.NotEmpty(s.t, values.Get(wicket.AuthorizeRequestRequest))
					values.Set(wicket.AuthorizeRequestRequest, object)
				})
			}
		},
		formPushed: func(s *loginScene, object string) (step, func(string) string) {
			status, answer := s.push(url.Values{wicket.AuthorizeRequestClientId: {sceneClient}, wicket.AuthorizeRequestRequest: {object}})
			require.Equal(s.t, http.StatusCreated, status, "%v", answer)
			uri := answer["request_uri"].(string)
			entered := s.open("/" + wicket.ProtocolRoutePathsAuthorize + "?" + url.Values{
				wicket.AuthorizeRequestClientId: {sceneClient}, wicket.AuthorizeRequestRequestUri: {uri},
			}.Encode())
			return entered, func(object string) string {
				key, err := storage.PushedAuthorizationRequestKey(uri)
				require.NoError(s.t, err)
				record, err := s.pushed.TakePushedAuthorizationRequest(s.t.Context(), key)
				require.NoError(s.t, err)
				protector := integration_common.NewPushedAuthorizationProtection().Create(storage.PushedAuthorizationRequestPurpose)
				parameters, err := storage.UnprotectPushedAuthorizationParameters(protector, record.Payload)
				require.NoError(s.t, err)
				parameters.Set(wicket.AuthorizeRequestRequest, object)
				record.Payload, err = storage.ProtectPushedAuthorizationParameters(protector, parameters)
				require.NoError(s.t, err)
				require.NoError(s.t, s.pushed.StorePushedAuthorizationRequest(s.t.Context(), key, record))
				return entered.returnUrl
			}
		},
	}
	for by, enter := range enter {
		for _, form := range integration_common.TokenForms() {
			t.Run(string(by)+"/"+form.Name, func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: by}, func(t *testing.T, s *loginScene) {
					object := s.requestObject(sceneParameters(nil))
					entered, replace := enter(s, object)
					s.requirePage(entered, "login")
					returnUrl := replace(form.Of(integration_common.TokenKey{Private: s.objectKey, Algorithm: "ES256"}, object))
					s.authenticate("alice")
					answered := s.open(returnUrl)
					if form.Verdict == integration_common.TokenAccepted {
						s.requireCode(answered)
						return
					}
					s.requirePage(answered, "error")
					s.requireError(answered, wicket.AuthorizeErrorsInvalidRequestObject)
				})
			})
		}
	}
}
