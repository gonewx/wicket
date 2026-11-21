// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
)

func TestDiscoveryHandlerAdvertisesClientRegistration(t *testing.T) {
	t.Parallel()

	registrationRoute := "/" + wicket.ProtocolRoutePathsClientRegistration
	routed := append([]string{registrationRoute}, registeredEndpointPaths...)
	const hostEndpoint = "https://registration.host.example/register"
	const localHostEndpoint = advertisementBaseUrl + "/connect/register"

	tests := map[string]struct {
		served bool
		routes []string
		// custom is the host's custom registration_endpoint entry, if any.
		custom string
		// want is the advertised endpoint, "" for none.
		want string
	}{
		"enabled":                               {served: true, routes: routed, want: advertisementBaseUrl + registrationRoute},
		"enabled, route not registered":         {served: true, routes: registeredEndpointPaths},
		"not enabled":                           {routes: routed},
		"not enabled, host entry kept":          {routes: routed, custom: hostEndpoint, want: hostEndpoint},
		"not enabled, local host entry kept":    {routes: routed, custom: localHostEndpoint, want: localHostEndpoint},
		"enabled, host entry replaced":          {served: true, routes: routed, custom: hostEndpoint, want: advertisementBaseUrl + registrationRoute},
		"enabled, unrouted, host entry is kept": {served: true, routes: registeredEndpointPaths, custom: hostEndpoint, want: hostEndpoint},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := config_options.NewWicketOptions()
			generated := map[string]any{}
			if tc.custom != "" {
				// The generator copies the custom entries into the document.
				options.Discovery.CustomEntries = map[string]any{wicket.DiscoveryRegistrationEndpoint: tc.custom}
				generated[wicket.DiscoveryRegistrationEndpoint] = tc.custom
			}
			handler := NewDiscoveryHandler(
				&fakeDiscoveryResponseGenerator{document: generated},
				&fakeServerUrls{base: advertisementBaseUrl + "/"},
				&fakeIssuerNameService{issuer: advertisementBaseUrl},
				options,
				tc.routes,
				noOpBackChannelLogout{},
				nil,
				quietLogger(),
			)
			if tc.served {
				handler.ServeClientRegistration()
			}

			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, advertisementBaseUrl+wicket.ProtocolRoutePathsDiscoveryConfiguration, nil)
			if err := handler.Process(recorder, request); err != nil {
				t.Fatalf("Process: %v", err)
			}
			var document map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
				t.Fatalf("unmarshal document: %v", err)
			}
			got, ok := document[wicket.DiscoveryRegistrationEndpoint]
			if tc.want == "" {
				if ok {
					t.Fatalf("%s advertised as %v", wicket.DiscoveryRegistrationEndpoint, got)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("%s = %v, want %s", wicket.DiscoveryRegistrationEndpoint, got, tc.want)
			}
		})
	}
}
