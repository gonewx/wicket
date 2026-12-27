// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

func TestAuthorizeRequestRefusesRepeatedParameters(t *testing.T) {
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		for _, name := range []string{"client_id", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce", "prompt", "max_age", "display", "ui_locales", "id_token_hint", "login_hint", "acr_values", "code_challenge", "code_challenge_method"} {
			values := sceneParameters(nil)
			value := values.Get(name)
			values[name] = []string{value, value}

			result := s.open("/" + wicket.ProtocolRoutePathsAuthorize + "?" + values.Encode())
			require.Equal(t, "error", result.page, "%s: %+v", name, result)
			s.requireError(result, wicket.AuthorizeErrorsInvalidRequest)

			status, answer := s.push(values)
			require.Equal(t, http.StatusBadRequest, status, "%s pushed: %v", name, answer)
			require.Equal(t, "invalid_request", answer["error"], name)
		}
		// Parameters the server does not know are ignored.
		s.requireCode(s.start(url.Values{"vendor_hint": {"a", "b"}}))
	})
}

// The request object prevails over a parameter next to it, however often that
// one comes. A parameter the object does not give is read from there.
func TestRepeatedParametersNextToARequestObject(t *testing.T) {
	forEachObjectForm(t, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		twice := url.Values{"login_hint": {"a", "b"}}
		s.requireCode(s.startSigned(map[string]any{"login_hint": "c"}, twice))

		result := s.startSigned(nil, twice)
		s.requireError(result, wicket.AuthorizeErrorsInvalidRequest)
		require.Equal(t, "login_hint must not be repeated", result.description)

		// The object cannot stand in for the parameters that lead to it.
		for _, name := range []string{"client_id", "request", "request_uri"} {
			address, err := url.Parse(s.address(nil))
			require.NoError(t, err)
			query := address.Query()
			if !query.Has(name) {
				continue
			}
			query.Add(name, query.Get(name))
			result = s.open(address.Path + "?" + query.Encode())
			s.requirePage(result, "error")
			s.requireError(result, wicket.AuthorizeErrorsInvalidRequest)
			require.Equal(t, name+" must not be repeated", result.description)
		}
	})
}

func TestStateIsReturnedUnchanged(t *testing.T) {
	for _, form := range parameterForms {
		inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			for _, state := range []string{" padded ", "tab\t", " ", "a  b"} {
				result := s.start(url.Values{"state": {state}})
				s.requireCode(result)
				location, err := url.Parse(result.location)
				require.NoError(t, err)
				require.Equal(t, []string{state}, location.Query()["state"], "%s %q", form, state)
			}
			location, err := url.Parse(s.start(url.Values{"state": {""}}).location)
			require.NoError(t, err)
			require.NotContains(t, location.Query(), "state")
		})
	}
}

// The hash covers the state as the client sent it, white space included.
func TestStateHashCoversTheUnchangedState(t *testing.T) {
	emitHash := func(root *di.Root) {
		godi.GetRequired[*config_options.WicketOptions](root).EmitStateHash = true
	}
	inBubble(t, sceneOptions{configure: emitHash}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		for _, state := range []string{"plain", " padded ", "tab\t", " "} {
			want, err := utils.CreateHashClaimValue(state, "ES256")
			require.NoError(t, err)
			result := s.start(url.Values{"state": {state}})
			s.requireCode(result)
			require.Equal(t, want, s.redeem(result.code)["s_hash"], "%q", state)
		}
	})

	// The authorization endpoint hashes the same value.
	hybrid := sceneOptions{configure: emitHash, client: func(c *storage_models.Client) {
		require.NoError(t, c.SetAllowedGrantTypes(wicket.GrantTypesHybrid))
	}}
	inBubble(t, hybrid, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		result := s.start(url.Values{"response_type": {"code id_token"}, "state": {" padded "}})
		s.requirePage(result, "client")
		location, err := url.Parse(result.location)
		require.NoError(t, err)
		fragment, err := url.ParseQuery(location.EscapedFragment())
		require.NoError(t, err)
		parts := strings.Split(fragment.Get("id_token"), ".")
		require.Len(t, parts, 3)
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		claims := map[string]any{}
		require.NoError(t, json.Unmarshal(payload, &claims))
		want, err := utils.CreateHashClaimValue(" padded ", "ES256")
		require.NoError(t, err)
		require.Equal(t, want, claims["s_hash"])
	})
}

func TestRestrictedIdentityProviderIsRemovedWhereverItStands(t *testing.T) {
	for acr, want := range map[string]string{
		"idp:bad":                    "",
		"level1 idp:bad":             "level1",
		"tenant:t idp:bad level1":    "tenant:t level1",
		"idp:bad level1 idp:another": "level1",
		"level1 idp:google":          "level1 idp:google",
	} {
		inBubble(t, sceneOptions{client: func(c *storage_models.Client) {
			c.IdentityProviderRestrictions = []string{"google", wicket.LocalIdentityProvider}
		}}, func(t *testing.T, s *loginScene) {
			result := s.startAtLogin(url.Values{"acr_values": {acr}})
			require.Equal(t, want, s.returned(result.returnUrl).Get("acr_values"), acr)
			if want != "" && want != "level1 idp:google" {
				s.authenticate("alice")
				require.NotEqual(t, "login", s.open(result.returnUrl).page, "login loop for %q", acr)
			}
		})
	}
}
