// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// endpointProbe stands for the client authentication and the request
// validation of an endpoint. It notes what reaches them and refuses every
// request with invalid_scope.
type endpointProbe struct {
	authenticated bool
	validated     bool
	values        url.Values
}

func (p *endpointProbe) record(values url.Values) error {
	p.validated, p.values = true, values
	return wicket.AuthorizeErrorsInvalidScope
}

type probeClients struct{ *endpointProbe }

func (p probeClients) Validate(*http.Request) *validators_models.ClientSecretValidationResult {
	p.authenticated = true
	return authenticatedRevocationClient()
}

type probeApis struct{ *endpointProbe }

func (p probeApis) Validate(*http.Request) *validators_models.ApiSecretValidationResult {
	p.authenticated = true
	result := validators_models.NewApiSecretValidationResult()
	result.Resource = storage_models.NewApiResource()
	return result
}

type probeTokenRequests struct{ *endpointProbe }

func (p probeTokenRequests) ValidateRequest(_ context.Context, values url.Values, _ *validators_models.ClientSecretValidationResult) (*validators_models.TokenRequestValidationResult, error) {
	return validators_models.NewTokenRequestValidationResult(validators_models.NewValidatedTokenRequest(),
		validators_models.WithTokenRequestValidationResultError(p.record(values))), nil
}

type probeIntrospectionRequests struct{ *endpointProbe }

func (p probeIntrospectionRequests) Validate(_ context.Context, values url.Values, _ *storage_models.ApiResource) (*validators_models.IntrospectionRequestValidationResult, error) {
	result := validators_models.NewIntrospectionRequestValidationResult()
	result.Error = p.record(values)
	return result, nil
}

type probeBackchannelRequests struct{ *endpointProbe }

func (p probeBackchannelRequests) Validate(_ context.Context, values url.Values, _ *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	return validators_models.NewBackchannelAuthenticationRequestValidationError(p.record(values), "")
}

type parameterEndpoint struct {
	name    string
	handler func(*endpointProbe) hosting.EndpointHandler
	// body is a valid request.
	body string
	// known are the parameters of the endpoint besides the credentials.
	known []string
}

var credentialNames = []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"}

func urlCheckedEndpoints() []parameterEndpoint {
	return []parameterEndpoint{
		{"token", func(p *endpointProbe) hosting.EndpointHandler {
			return NewTokenHandlerWithOptions(probeClients{p}, probeTokenRequests{p}, &fakeTokenResponseGenerator{}, config_options.NewWicketOptions(), nil)
		}, "client_id=c&grant_type=client_credentials", []string{"grant_type", "scope", "resource", "code", "redirect_uri",
			"code_verifier", "refresh_token", "username", "password", "device_code", "auth_req_id"}},
		{"introspection", func(p *endpointProbe) hosting.EndpointHandler {
			return NewIntrospectionHandlerWithOptions(probeApis{p}, probeIntrospectionRequests{p}, &fakeIntrospectionResponseGenerator{}, config_options.NewWicketOptions(), nil)
		}, "client_id=c&token=t", []string{"token", "token_type_hint"}},
		{"backchannel authentication", func(p *endpointProbe) hosting.EndpointHandler {
			return NewBackchannelAuthenticationHandlerWithOptions(probeClients{p}, probeBackchannelRequests{p}, config_options.NewWicketOptions())
		}, "client_id=c&scope=openid&login_hint=bob", []string{"scope", "resource", "request", "acr_values", "binding_message",
			"client_notification_token", "id_token_hint", "login_hint", "login_hint_token", "requested_expiry", "user_code"}},
	}
}

// send posts body to the endpoint with query in its address.
func (e parameterEndpoint) send(t *testing.T, query, body string) (*endpointProbe, *httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	probe := &endpointProbe{}
	request := httptest.NewRequest(http.MethodPost, "https://wicket.test/endpoint?"+query, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	require.NoError(t, e.handler(probe).Process(recorder, request))
	var answer map[string]any
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &answer))
	return probe, recorder, answer
}

func TestKnownParametersInTheUrlAreRefused(t *testing.T) {
	for _, endpoint := range urlCheckedEndpoints() {
		for _, name := range slices.Concat(credentialNames, endpoint.known) {
			for form, query := range map[string]string{
				"value":        name + "=private-7f3a",
				"no value":     name + "=",
				"name only":    name,
				"with unknown": "tenant=acme&" + name + "=private-7f3a",
			} {
				t.Run(endpoint.name+"/"+name+"/"+form, func(t *testing.T) {
					probe, recorder, answer := endpoint.send(t, query, endpoint.body)
					require.Equal(t, http.StatusBadRequest, recorder.Code)
					require.Equal(t, "invalid_request", answer["error"])
					require.Equal(t, name+" must be sent in the request body", answer["error_description"])
					require.NotContains(t, recorder.Body.String(), "private-7f3a")
					require.False(t, probe.authenticated, "authenticated before the check")
					require.False(t, probe.validated)
				})
			}
		}
	}
}

// TestUnknownParametersInTheUrlReachTheValidator keeps the parameters of a
// host working, such as a tenant in the address of the endpoint.
func TestUnknownParametersInTheUrlReachTheValidator(t *testing.T) {
	for _, endpoint := range urlCheckedEndpoints() {
		t.Run(endpoint.name, func(t *testing.T) {
			probe, _, answer := endpoint.send(t, "tenant=url&region=eu", endpoint.body+"&tenant=body")
			require.Equal(t, "invalid_scope", answer["error"])
			require.True(t, probe.authenticated)
			require.Equal(t, []string{"body", "url"}, probe.values["tenant"])
			require.Equal(t, "body", probe.values.Get("tenant"))
			require.Equal(t, []string{"eu"}, probe.values["region"])
		})
	}
}

type probeRevocationRequests struct{ *endpointProbe }

func (p probeRevocationRequests) ValidateRequest(_ context.Context, values url.Values, _ *storage_models.Client) (*validators_models.TokenRevocationRequestValidationResult, error) {
	result := validators_models.NewTokenRevocationRequestValidationResult()
	result.Error = p.record(values)
	return result, nil
}

type probeDeviceRequests struct{ *endpointProbe }

func (p probeDeviceRequests) ValidateRequest(_ context.Context, values url.Values, _ *validators_models.ClientSecretValidationResult) *validators_models.DeviceAuthorizationRequestValidationResult {
	return deviceValidation(p.record(values))
}

// repeatCheckedEndpoints are the endpoints other than the token endpoint whose
// known parameters may come once.
func repeatCheckedEndpoints() []parameterEndpoint {
	return append(urlCheckedEndpoints()[1:],
		parameterEndpoint{"revocation", func(p *endpointProbe) hosting.EndpointHandler {
			return NewTokenRevocationHandler(probeClients{p}, probeRevocationRequests{p}, &fakeRevocationResponseGenerator{}, nil, config_options.NewWicketOptions(), nil)
		}, "client_id=c&token=t", []string{"token", "token_type_hint"}},
		parameterEndpoint{"device authorization", func(p *endpointProbe) hosting.EndpointHandler {
			return NewDeviceAuthorizationHandler(probeClients{p}, probeDeviceRequests{p}, &fakeDeviceAuthorizationResponseGenerator{}, &fakeServerUrls{}, config_options.NewWicketOptions(), nil)
		}, "client_id=c&scope=openid", []string{"scope"}},
	)
}

func TestRepeatedParametersAreRefused(t *testing.T) {
	for _, endpoint := range repeatCheckedEndpoints() {
		valid, err := url.ParseQuery(endpoint.body)
		require.NoError(t, err)
		for _, name := range slices.Concat(credentialNames, endpoint.known) {
			if name == "resource" {
				continue
			}
			for form, list := range map[string][]string{
				"same":        {"private-7f3a", "private-7f3a"},
				"different":   {"private-7f3a", "private-9b1c"},
				"empty last":  {"private-7f3a", ""},
				"empty first": {"", "private-7f3a"},
				"both empty":  {"", ""},
			} {
				t.Run(endpoint.name+"/"+name+"/"+form, func(t *testing.T) {
					values := maps.Clone(valid)
					values[name] = list
					probe, recorder, answer := endpoint.send(t, "", values.Encode())
					require.Equal(t, http.StatusBadRequest, recorder.Code)
					require.Equal(t, "invalid_request", answer["error"])
					if endpoint.name == "introspection" || endpoint.name == "backchannel authentication" {
						require.Equal(t, name+" must not be repeated", answer["error_description"])
					} else {
						require.NotContains(t, answer, "error_description")
					}
					require.NotContains(t, recorder.Body.String(), "private-")
					require.False(t, probe.authenticated, "authenticated before the check")
					require.False(t, probe.validated)
				})
			}
		}
	}
}

func TestParametersThatMayBeRepeated(t *testing.T) {
	for _, endpoint := range repeatCheckedEndpoints() {
		for _, name := range []string{"resource", "vendor_hint"} {
			t.Run(endpoint.name+"/"+name, func(t *testing.T) {
				probe, _, answer := endpoint.send(t, "", endpoint.body+"&"+name+"=a&"+name+"=b")
				require.Equal(t, "invalid_scope", answer["error"])
				require.True(t, probe.authenticated)
				require.Equal(t, []string{"a", "b"}, probe.values[name])
			})
		}
	}
}

// TestRepeatedParametersNextToARequestObject leaves the outer parameters to
// the validator: they do not count when the object gives them.
func TestRepeatedParametersNextToARequestObject(t *testing.T) {
	endpoint := urlCheckedEndpoints()[2]
	for body, description := range map[string]string{
		"client_id=c&request=x&scope=a&scope=b":                       "",
		"client_id=c&request=x&login_hint=a&login_hint=":              "",
		"client_id=c&client_id=c&request=x":                           "client_id must not be repeated",
		"client_id=c&client_secret=&client_secret=&request=x":         "client_secret must not be repeated",
		"client_id=c&request=x&request=x":                             "request must not be repeated",
		"client_id=c&request=x&request=":                              "request must not be repeated",
		"client_id=c&request=&request=x":                              "request must not be repeated",
		"client_id=c&request=&scope=a&scope=b":                        "scope must not be repeated",
		"client_id=c&request=x&client_assertion=a&client_assertion=b": "client_assertion must not be repeated",
	} {
		t.Run(body, func(t *testing.T) {
			probe, _, answer := endpoint.send(t, "", body)
			require.Equal(t, description == "", probe.validated)
			if description != "" {
				require.Equal(t, "invalid_request", answer["error"])
				require.Equal(t, description, answer["error_description"])
				require.False(t, probe.authenticated)
			}
		})
	}
}
