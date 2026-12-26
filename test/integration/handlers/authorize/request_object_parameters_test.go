// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// objectForms are the ways a client can hand over a request object. With
// formPushed the request object is part of the pushed request.
var objectForms = []requestForm{formValue, formReference, formPushed}

// pagePush is the page of a step that the pushed authorization request
// endpoint refused.
const pagePush = "push"

// startSigned sends the browser to the server with a request object of
// members, on top of the parameters every request starts from, and with outer
// next to it. A pushed request has outer both in the form and next to the
// request_uri.
func (s *loginScene) startSigned(members map[string]any, outer url.Values) step {
	s.t.Helper()
	payload := map[string]any{"iss": sceneClient, "aud": sceneBase, "exp": time.Now().Add(24 * time.Hour).Unix()}
	for name, list := range sceneParameters(nil) {
		payload[name] = list[0]
	}
	maps.Copy(payload, members)
	object := compact(s.t, s.objectKey, sceneObjectKeyId, string(wicket.JwtTypesAuthorizationRequest), payload)

	values := cloneParameters(outer)
	values.Set(wicket.AuthorizeRequestClientId, sceneClient)
	switch s.form {
	case formValue:
		values.Set(wicket.AuthorizeRequestResponseType, payload[wicket.AuthorizeRequestResponseType].(string))
		values.Set(wicket.AuthorizeRequestRequest, object)
	case formReference:
		uri := fmt.Sprintf("https://%s/%x", sceneObjectHost, sha256.Sum256([]byte(object)))
		requestObjects.objects.Store(uri, object)
		values.Set(wicket.AuthorizeRequestResponseType, payload[wicket.AuthorizeRequestResponseType].(string))
		values.Set(wicket.AuthorizeRequestRequestUri, uri)
	case formPushed:
		pushed := cloneParameters(values)
		pushed.Set(wicket.AuthorizeRequestRequest, object)
		status, answer := s.push(pushed)
		if status != http.StatusCreated {
			result := step{status: status, page: pagePush}
			result.err, _ = answer["error"].(string)
			result.description, _ = answer["error_description"].(string)
			return result
		}
		values.Set(wicket.AuthorizeRequestRequestUri, answer["request_uri"].(string))
	default:
		require.Fail(s.t, "no request object", "form %s", s.form)
	}
	return s.open("/" + wicket.ProtocolRoutePathsAuthorize + "?" + values.Encode())
}

// requireRefused asserts that the request never reached the client: a pushed
// request is refused where it is pushed, any other one on the error page.
func (s *loginScene) requireRefused(result step, want error, description string) {
	s.t.Helper()
	if s.form == formPushed {
		s.requirePage(result, pagePush)
		require.Equal(s.t, http.StatusBadRequest, result.status)
	} else {
		s.requirePage(result, "error")
	}
	if s.form == formReference && want == wicket.AuthorizeErrorsInvalidRequestObject {
		want, description = wicket.AuthorizeErrorsInvalidRequestUri, ""
	}
	s.requireError(result, want)
	require.Equal(s.t, description, result.description)
}

func forEachObjectForm(t *testing.T, body func(t *testing.T, s *loginScene)) {
	t.Helper()
	t.Parallel()
	for _, form := range objectForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, body)
		})
	}
}

// exchange sends a token request for code and returns its answer.
func (s *loginScene) exchange(code string, extra url.Values) (int, map[string]any) {
	s.t.Helper()
	values := url.Values{
		"grant_type":   {wicket.GrantTypeAuthorizationCode},
		"code":         {code},
		"redirect_uri": {sceneRedirect},
	}
	maps.Copy(values, extra)
	return s.post(integration_common.TokenEndpoint, values)
}

const (
	sceneVerifier = "verifier-of-the-client-0123456789-0123456789-0123456789"
	otherVerifier = "verifier-of-somebody-0123456789-0123456789-0123456789"
)

func challengeOf(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// TestSignedParametersPrevail: whatever stands next to a request object, also
// an empty value, never replaces what the client signed.
func TestSignedParametersPrevail(t *testing.T) {
	requirePageOf := func(page string) func(*loginScene, step) {
		return func(s *loginScene, result step) { s.requirePage(result, page) }
	}
	cases := []struct {
		name   string
		signed map[string]any
		// other is a value of another meaning for the same parameter.
		parameter, other string
		check            func(s *loginScene, result step)
	}{
		{"prompt login", map[string]any{promptParameter: "login"}, promptParameter, "none", requirePageOf("login")},
		{"prompt consent", map[string]any{promptParameter: "consent"}, promptParameter, "none", requirePageOf("consent")},
		{"max_age", map[string]any{maxAgeParameter: "60"}, maxAgeParameter, "99999999", requirePageOf("login")},
		{
			"response_mode", map[string]any{wicket.AuthorizeRequestResponseMode: wicket.ResponseModesFormPost},
			wicket.AuthorizeRequestResponseMode, wicket.ResponseModesQuery,
			func(s *loginScene, result step) {
				s.requirePage(result, "")
				require.Equal(s.t, http.StatusOK, result.status)
			},
		},
		{
			"nonce", map[string]any{wicket.AuthorizeRequestNonce: "signed"}, wicket.AuthorizeRequestNonce, "outer",
			func(s *loginScene, result step) {
				s.requireCode(result)
				require.Equal(s.t, "signed", s.redeem(result.code)["nonce"])
			},
		},
		{
			"code_challenge", map[string]any{
				wicket.AuthorizeRequestCodeChallenge:       challengeOf(sceneVerifier),
				wicket.AuthorizeRequestCodeChallengeMethod: wicket.CodeChallengeMethodsSha256,
			}, wicket.AuthorizeRequestCodeChallenge, challengeOf(otherVerifier),
			func(s *loginScene, result step) {
				s.requireCode(result)
				status, answer := s.exchange(result.code, url.Values{"code_verifier": {sceneVerifier}})
				require.Equal(s.t, http.StatusOK, status, "%v", answer)
			},
		},
	}
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		time.Sleep(2 * time.Minute)
		for _, tc := range cases {
			for _, outer := range [][]string{nil, {""}, {tc.other}, {"", tc.other}, {tc.other, ""}} {
				t.Logf("%s, outer %q", tc.name, outer)
				values := url.Values{}
				if outer != nil {
					values[tc.parameter] = outer
				}
				tc.check(s, s.startSigned(tc.signed, values))
			}
		}
	})
}

// TestSignedEmptyParameter: an empty value in the request object stands for a
// parameter that is not given, and still replaces the outer one.
func TestSignedEmptyParameter(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		time.Sleep(2 * time.Minute)
		for _, outer := range [][]string{{"login"}, {""}, {"", "login"}} {
			s.requireCode(s.startSigned(map[string]any{promptParameter: ""}, url.Values{promptParameter: outer}))
		}
		s.requireCode(s.startSigned(map[string]any{maxAgeParameter: ""}, url.Values{maxAgeParameter: {"0"}}))
	})
}

// TestUnsetParameterIsNotTakenFromTheQuery: null and an empty array give no
// value, and the outer value does not take their place.
func TestUnsetParameterIsNotTakenFromTheQuery(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		for _, unset := range []any{nil, []any{}} {
			signed := map[string]any{promptParameter: unset, "custom": unset}
			for _, name := range []string{promptParameter, "custom"} {
				for _, outer := range [][]string{{"login"}, {""}, {"", "login"}} {
					t.Logf("%s signed as %v, outer %q", name, unset, outer)
					s.requireRefused(s.startSigned(signed, url.Values{name: outer}), wicket.AuthorizeErrorsInvalidRequestObject, "Invalid JWT request")
				}
			}
			s.requireCode(s.startSigned(signed, nil))
			s.requireCode(s.startSigned(signed, url.Values{"unrelated": {"value"}}))
		}
	})
}

// TestUnsetParameterIsLogged: the client gets the answer of any other request
// object that is not valid, so the log names the parameter. The name comes
// from the request; it is cut and cannot start another line.
func TestUnsetParameterIsLogged(t *testing.T) {
	long := strings.Repeat("n", 5000)
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		for name, want := range map[string]string{
			promptParameter:      promptParameter,
			"a\r\nlevel=ERROR b": "a??level=ERROR b",
			"a\x1b[31mb\x00":     "a?[31mb?",
			// A line separator, U+2028.
			"a\xe2\x80\xa8b": "a?b",
			long:             long[:64],
		} {
			s.logs.reset()
			s.requireRefused(s.startSigned(map[string]any{name: nil}, url.Values{name: {"outer-value"}}), wicket.AuthorizeErrorsInvalidRequestObject, "Invalid JWT request")
			records := s.logs.find(slog.LevelWarn, "request object")
			require.Len(t, records, 1)
			require.Equal(t, map[string]string{"clientId": sceneClient, "parameter": want}, records[0].attrs)
		}
		s.logs.reset()
		s.startSigned(map[string]any{promptParameter: nil}, nil)
		require.Empty(t, s.logs.find(slog.LevelWarn, "request object"))
	})
}

// TestUnsetParameterThroughAnInteraction: the way back from the login page
// does not mistake what the server added for a parameter of the client.
func TestUnsetParameterThroughAnInteraction(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		entered := s.startSigned(map[string]any{promptParameter: "login", maxAgeParameter: nil}, nil)
		s.requirePage(entered, "login")
		time.Sleep(time.Second)
		s.authenticate("alice")
		s.requireCode(s.open(entered.returnUrl))
	})
}

func TestParameterOnlyInTheQuery(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		time.Sleep(2 * time.Minute)
		s.requirePage(s.startSigned(nil, loginParameters(promptParameter, "consent")), "consent")
		s.requirePage(s.startSigned(nil, loginParameters(promptParameter, "login")), "login")
		s.requirePage(s.startSigned(nil, loginParameters(maxAgeParameter, "60")), "login")
	})
}

func TestNumericMaximumAge(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		time.Sleep(2 * time.Minute)
		for _, accepted := range []string{"600", "1000000", "2592000", "31536000", "3000.0", "1e6", `"1000000"`} {
			t.Log("max_age", accepted)
			s.requireCode(s.startSigned(map[string]any{maxAgeParameter: json.RawMessage(accepted)}, nil))
		}
		for _, exceeded := range []string{"0", "60", "60.0"} {
			s.requirePage(s.startSigned(map[string]any{maxAgeParameter: json.RawMessage(exceeded)}, nil), "login")
		}
		for _, refused := range []string{"1.5", "-1", "1e30", "true", `"1e6"`} {
			t.Log("max_age", refused)
			s.requireRefused(s.startSigned(map[string]any{maxAgeParameter: json.RawMessage(refused)}, nil), wicket.AuthorizeErrorsInvalidRequest, "Invalid max_age")
		}
		// The number survives the way through the login page.
		time.Sleep(1000000 * time.Second)
		entered := s.startSigned(map[string]any{maxAgeParameter: 1000000}, nil)
		s.requirePage(entered, "login")
		s.authenticate("alice")
		s.requireCode(s.open(entered.returnUrl))
	})
}
