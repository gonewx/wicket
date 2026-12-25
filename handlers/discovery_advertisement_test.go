// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
)

const advertisementBaseUrl = "https://wicket.test"

// registeredEndpointPaths mirrors the default endpoint registrations.
var registeredEndpointPaths = []string{
	"/" + wicket.ProtocolRoutePathsAuthorize,
	"/" + wicket.ProtocolRoutePathsAuthorizeCallback,
	"/" + wicket.ProtocolRoutePathsToken,
	wicket.ProtocolRoutePathsDiscoveryConfiguration,
	wicket.ProtocolRoutePathsDiscoveryWebKeys,
	"/" + wicket.ProtocolRoutePathsCheckSession,
	"/" + wicket.ProtocolRoutePathsBackchannelAuthentication,
	"/" + wicket.ProtocolRoutePathsIntrospection,
	"/" + wicket.ProtocolRoutePathsUserInfo,
	"/" + wicket.ProtocolRoutePathsEndSession,
	"/" + wicket.ProtocolRoutePathsEndSessionCallback,
}

func advertisementUrl(path string) string {
	return advertisementBaseUrl + "/" + strings.TrimLeft(path, "/")
}

// generatedDocument mirrors the entries the generator emits for default
// endpoint options, optionally with the mutual TLS additions.
func generatedDocument(mutualTls bool) map[string]any {
	document := map[string]any{
		wicket.DiscoveryIssuer:                             advertisementBaseUrl,
		wicket.DiscoveryJwksUri:                            advertisementUrl(wicket.ProtocolRoutePathsDiscoveryWebKeys),
		wicket.DiscoveryAuthorizationEndpoint:              advertisementUrl(wicket.ProtocolRoutePathsAuthorize),
		wicket.DiscoveryTokenEndpoint:                      advertisementUrl(wicket.ProtocolRoutePathsToken),
		wicket.DiscoveryUserInfoEndpoint:                   advertisementUrl(wicket.ProtocolRoutePathsUserInfo),
		wicket.DiscoveryEndSessionEndpoint:                 advertisementUrl(wicket.ProtocolRoutePathsEndSession),
		wicket.DiscoveryCheckSessionIframe:                 advertisementUrl(wicket.ProtocolRoutePathsCheckSession),
		wicket.DiscoveryRevocationEndpoint:                 advertisementUrl(wicket.ProtocolRoutePathsRevocation),
		wicket.DiscoveryIntrospectionEndpoint:              advertisementUrl(wicket.ProtocolRoutePathsIntrospection),
		wicket.DiscoveryDeviceAuthorizationEndpoint:        advertisementUrl(wicket.ProtocolRoutePathsDeviceAuthorization),
		wicket.DiscoveryBackchannelAuthenticationEndpoint:  advertisementUrl(wicket.ProtocolRoutePathsBackchannelAuthentication),
		wicket.DiscoveryFrontChannelLogoutSupported:        true,
		wicket.DiscoveryFrontChannelLogoutSessionSupported: true,
		wicket.DiscoveryBackchannelLogoutSupported:         true,
		wicket.DiscoveryBackchannelLogoutSessionSupported:  true,
		wicket.DiscoveryGrantTypesSupported: []string{
			wicket.GrantTypeAuthorizationCode,
			wicket.GrantTypeClientCredentials,
			wicket.GrantTypeRefreshToken,
			wicket.GrantTypeImplicit,
			wicket.GrantTypeDeviceCode,
			wicket.GrantTypeBackchannelAuthentication,
		},
		wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported: []string{
			wicket.EndpointAuthenticationMethodsBasicAuthentication,
			wicket.EndpointAuthenticationMethodsPostBody,
		},
		wicket.DiscoveryAuthorizationResponseIssParameterSupported: true,
	}
	if mutualTls {
		document[wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported] = append(
			document[wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported].([]string),
			wicket.EndpointAuthenticationMethodsTlsClientAuth,
			wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
		)
		document[wicket.DiscoveryTlsClientCertificateBoundAccessTokens] = true
		document[wicket.DiscoveryMtlsEndpointAliases] = map[string]string{
			wicket.DiscoveryTokenEndpoint:               advertisementUrl(wicket.ProtocolRoutePathsMtlsToken),
			wicket.DiscoveryRevocationEndpoint:          advertisementUrl(wicket.ProtocolRoutePathsMtlsRevocation),
			wicket.DiscoveryIntrospectionEndpoint:       advertisementUrl(wicket.ProtocolRoutePathsMtlsIntrospection),
			wicket.DiscoveryDeviceAuthorizationEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsDeviceAuthorization),
		}
	}
	return document
}

type noOpBackChannelLogout struct{}

func (noOpBackChannelLogout) SendLogoutNotificationsAsync(*contexts.LogoutNotificationContext) error {
	return nil
}

type markedBackChannelLogout struct {
	noOpBackChannelLogout
	delivers bool
}

func (s markedBackChannelLogout) DeliversBackChannelLogout() bool { return s.delivers }

func newRecordingLogger() (*slog.Logger, *bytes.Buffer) {
	buffer := &bytes.Buffer{}
	return slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})), buffer
}

func TestFilterDiscoveryAdvertisement(t *testing.T) {
	t.Parallel()

	defaultAssembly := func() discoveryAssembly {
		return discoveryAssembly{
			endpointPaths:     slices.Clone(registeredEndpointPaths),
			backChannelLogout: noOpBackChannelLogout{},
			authenticationMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
			},
		}
	}

	tests := []struct {
		name         string
		mutualTls    bool
		configure    func(*config_options.WicketOptions)
		assembly     func(discoveryAssembly) discoveryAssembly
		edit         func(map[string]any)
		present      []string
		absent       []string
		values       map[string]any
		grantTypes   []string
		authMethods  []string
		wantWarnings int
	}{
		{
			name: "default assembly withdraws unservable entries",
			present: []string{
				wicket.DiscoveryJwksUri,
				wicket.DiscoveryAuthorizationEndpoint,
				wicket.DiscoveryTokenEndpoint,
				wicket.DiscoveryUserInfoEndpoint,
				wicket.DiscoveryEndSessionEndpoint,
				wicket.DiscoveryIntrospectionEndpoint,
				wicket.DiscoveryBackchannelAuthenticationEndpoint,
				wicket.DiscoveryAuthorizationResponseIssParameterSupported,
			},
			absent: []string{
				wicket.DiscoveryRevocationEndpoint,
				wicket.DiscoveryDeviceAuthorizationEndpoint,
				wicket.DiscoveryCheckSessionIframe,
				wicket.DiscoveryFrontChannelLogoutSupported,
				wicket.DiscoveryFrontChannelLogoutSessionSupported,
				wicket.DiscoveryBackchannelLogoutSupported,
				wicket.DiscoveryBackchannelLogoutSessionSupported,
			},
			grantTypes: []string{
				wicket.GrantTypeAuthorizationCode,
				wicket.GrantTypeClientCredentials,
				wicket.GrantTypeRefreshToken,
				wicket.GrantTypeImplicit,
				wicket.GrantTypeBackchannelAuthentication,
			},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
			},
		},
		{
			name:      "server-side sessions enabled advertise front-channel logout",
			configure: func(o *config_options.WicketOptions) { o.ServerSideSessions.Enabled = true },
			present:   []string{wicket.DiscoveryCheckSessionIframe},
			values: map[string]any{
				wicket.DiscoveryFrontChannelLogoutSupported:        true,
				wicket.DiscoveryFrontChannelLogoutSessionSupported: true,
			},
		},
		{
			name: "server-side sessions enabled with end session switched off",
			configure: func(o *config_options.WicketOptions) {
				o.ServerSideSessions.Enabled = true
				o.Endpoints.EnableEndSessionEndpoint = false
			},
			absent: []string{
				wicket.DiscoveryEndSessionEndpoint,
				wicket.DiscoveryFrontChannelLogoutSupported,
				wicket.DiscoveryFrontChannelLogoutSessionSupported,
			},
		},
		{
			name:      "server-side session options missing withdraw front-channel logout",
			configure: func(o *config_options.WicketOptions) { o.ServerSideSessions = nil },
			absent: []string{
				wicket.DiscoveryFrontChannelLogoutSupported,
				wicket.DiscoveryFrontChannelLogoutSessionSupported,
			},
		},
		{
			name:      "endpoint options missing skip the switch rules",
			configure: func(o *config_options.WicketOptions) { o.Endpoints = nil },
			present: []string{
				wicket.DiscoveryAuthorizationEndpoint,
				wicket.DiscoveryTokenEndpoint,
				wicket.DiscoveryEndSessionEndpoint,
			},
		},
		{
			name:      "iss parameter switch off",
			configure: func(o *config_options.WicketOptions) { o.EmitIssuerIdentificationResponseParameter = false },
			absent:    []string{wicket.DiscoveryAuthorizationResponseIssParameterSupported},
		},
		{
			name:      "mutual TLS enabled without a tls parser",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.Enabled = true },
			absent: []string{
				wicket.DiscoveryTlsClientCertificateBoundAccessTokens,
				wicket.DiscoveryMtlsEndpointAliases,
			},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
			},
			wantWarnings: 1,
		},
		{
			name:      "mutual TLS with only the tls_client_auth parser",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.Enabled = true },
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods, wicket.EndpointAuthenticationMethodsTlsClientAuth)
				return a
			},
			present: []string{wicket.DiscoveryTlsClientCertificateBoundAccessTokens},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
				wicket.EndpointAuthenticationMethodsTlsClientAuth,
			},
			wantWarnings: 1,
		},
		{
			name:      "mutual TLS path aliases pointing at unregistered routes",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.Enabled = true },
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods,
					wicket.EndpointAuthenticationMethodsTlsClientAuth,
					wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
				)
				return a
			},
			edit: func(d map[string]any) {
				aliases := d[wicket.DiscoveryMtlsEndpointAliases].(map[string]string)
				// the generator's path form appends the route without a separator
				aliases[wicket.DiscoveryTokenEndpoint] = advertisementBaseUrl + wicket.ProtocolRoutePathsMtlsToken
			},
			present: []string{wicket.DiscoveryTlsClientCertificateBoundAccessTokens},
			absent:  []string{wicket.DiscoveryMtlsEndpointAliases},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
				wicket.EndpointAuthenticationMethodsTlsClientAuth,
				wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
			},
			wantWarnings: 1,
		},
		{
			name:      "mutual TLS domain aliases sharing the base URL prefix",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.DomainName = "wicket.test:8443" },
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods, wicket.EndpointAuthenticationMethodsTlsClientAuth)
				return a
			},
			edit: func(d map[string]any) {
				d[wicket.DiscoveryMtlsEndpointAliases] = map[string]string{
					wicket.DiscoveryTokenEndpoint: advertisementBaseUrl + ":8443/" + wicket.ProtocolRoutePathsToken,
				}
			},
			values: map[string]any{
				wicket.DiscoveryMtlsEndpointAliases: map[string]string{
					wicket.DiscoveryTokenEndpoint: advertisementBaseUrl + ":8443/" + wicket.ProtocolRoutePathsToken,
				},
			},
		},
		{
			name:      "mutual TLS fully servable logs no warning",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.Enabled = true },
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods,
					wicket.EndpointAuthenticationMethodsTlsClientAuth,
					wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
				)
				a.endpointPaths = append(a.endpointPaths,
					"/"+wicket.ProtocolRoutePathsRevocation,
					"/"+wicket.ProtocolRoutePathsDeviceAuthorization,
					"/"+wicket.ProtocolRoutePathsMtlsToken,
					"/"+wicket.ProtocolRoutePathsMtlsRevocation,
					"/"+wicket.ProtocolRoutePathsMtlsIntrospection,
					"/"+wicket.ProtocolRoutePathsMtlsDeviceAuthorization,
				)
				return a
			},
			present: []string{wicket.DiscoveryTlsClientCertificateBoundAccessTokens},
			values: map[string]any{
				wicket.DiscoveryMtlsEndpointAliases: map[string]string{
					wicket.DiscoveryTokenEndpoint:               advertisementUrl(wicket.ProtocolRoutePathsMtlsToken),
					wicket.DiscoveryRevocationEndpoint:          advertisementUrl(wicket.ProtocolRoutePathsMtlsRevocation),
					wicket.DiscoveryIntrospectionEndpoint:       advertisementUrl(wicket.ProtocolRoutePathsMtlsIntrospection),
					wicket.DiscoveryDeviceAuthorizationEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsDeviceAuthorization),
				},
			},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
				wicket.EndpointAuthenticationMethodsTlsClientAuth,
				wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
			},
			wantWarnings: 0,
		},
		{
			name:      "mutual TLS with only some aliases pruned logs one warning",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.Enabled = true },
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods,
					wicket.EndpointAuthenticationMethodsTlsClientAuth,
					wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
				)
				a.endpointPaths = append(a.endpointPaths,
					"/"+wicket.ProtocolRoutePathsMtlsToken,
					"/"+wicket.ProtocolRoutePathsMtlsIntrospection,
				)
				return a
			},
			present: []string{wicket.DiscoveryTlsClientCertificateBoundAccessTokens},
			values: map[string]any{
				wicket.DiscoveryMtlsEndpointAliases: map[string]string{
					wicket.DiscoveryTokenEndpoint:         advertisementUrl(wicket.ProtocolRoutePathsMtlsToken),
					wicket.DiscoveryIntrospectionEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsIntrospection),
				},
			},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
				wicket.EndpointAuthenticationMethodsTlsClientAuth,
				wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
			},
			wantWarnings: 1,
		},
		{
			name:      "mutual TLS keeps routed aliases of advertised endpoints",
			mutualTls: true,
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods, wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth)
				a.endpointPaths = append(a.endpointPaths,
					"/"+wicket.ProtocolRoutePathsMtlsIntrospection,
					"/"+wicket.ProtocolRoutePathsMtlsRevocation,
					"/"+wicket.ProtocolRoutePathsMtlsDeviceAuthorization,
				)
				return a
			},
			edit: func(d map[string]any) {
				aliases := d[wicket.DiscoveryMtlsEndpointAliases].(map[string]string)
				// sub-domain form: another host, judged by its primary endpoint only
				aliases[wicket.DiscoveryTokenEndpoint] = "https://mtls.wicket.test/" + wicket.ProtocolRoutePathsToken
			},
			values: map[string]any{
				wicket.DiscoveryMtlsEndpointAliases: map[string]string{
					wicket.DiscoveryTokenEndpoint:         "https://mtls.wicket.test/" + wicket.ProtocolRoutePathsToken,
					wicket.DiscoveryIntrospectionEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsIntrospection),
				},
			},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
				wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
			},
		},
		{
			name:      "mutual TLS aliases dropped once every primary endpoint is gone",
			mutualTls: true,
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.endpointPaths = []string{wicket.ProtocolRoutePathsDiscoveryConfiguration}
				a.authenticationMethods = []string{wicket.EndpointAuthenticationMethodsTlsClientAuth}
				return a
			},
			absent: []string{wicket.DiscoveryMtlsEndpointAliases, wicket.DiscoveryTokenEndpoint},
		},
		{
			name: "back-channel logout capability implemented",
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.backChannelLogout = markedBackChannelLogout{delivers: true}
				return a
			},
			values: map[string]any{
				wicket.DiscoveryBackchannelLogoutSupported:        true,
				wicket.DiscoveryBackchannelLogoutSessionSupported: true,
			},
		},
		{
			name: "back-channel logout capability reporting false",
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.backChannelLogout = markedBackChannelLogout{delivers: false}
				return a
			},
			absent: []string{
				wicket.DiscoveryBackchannelLogoutSupported,
				wicket.DiscoveryBackchannelLogoutSessionSupported,
			},
		},
		{
			name: "registered revocation and device routes restore their entries",
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.endpointPaths = append(a.endpointPaths,
					"/"+wicket.ProtocolRoutePathsRevocation,
					"/"+strings.ToUpper(wicket.ProtocolRoutePathsDeviceAuthorization),
				)
				return a
			},
			present: []string{
				wicket.DiscoveryRevocationEndpoint,
				wicket.DiscoveryDeviceAuthorizationEndpoint,
			},
			grantTypes: []string{
				wicket.GrantTypeAuthorizationCode,
				wicket.GrantTypeClientCredentials,
				wicket.GrantTypeRefreshToken,
				wicket.GrantTypeImplicit,
				wicket.GrantTypeDeviceCode,
				wicket.GrantTypeBackchannelAuthentication,
			},
		},
		{
			name: "host custom endpoint pointing at an unregistered path",
			configure: func(o *config_options.WicketOptions) {
				o.Discovery.CustomEntries = map[string]any{
					"foo_endpoint": advertisementBaseUrl + "/foo",
					"bar_endpoint": "~/bar",
				}
			},
			edit: func(d map[string]any) {
				d["foo_endpoint"] = advertisementBaseUrl + "/foo"
				d["bar_endpoint"] = advertisementBaseUrl + "/bar"
			},
			values: map[string]any{
				"foo_endpoint": advertisementBaseUrl + "/foo",
				"bar_endpoint": advertisementBaseUrl + "/bar",
			},
		},
		{
			name: "generated value replacing a custom entry is withdrawn without its route",
			configure: func(o *config_options.WicketOptions) {
				o.Discovery.CustomEntries = map[string]any{
					wicket.DiscoveryRevocationEndpoint: "https://elsewhere.test/revoke",
				}
			},
			absent: []string{wicket.DiscoveryRevocationEndpoint},
		},
		{
			name: "custom entries equal to the generated values are withdrawn without routes or delivery",
			configure: func(o *config_options.WicketOptions) {
				o.Discovery.ExpandRelativePathsInCustomEntries = true
				o.Discovery.CustomEntries = map[string]any{
					wicket.DiscoveryRevocationEndpoint:          advertisementUrl(wicket.ProtocolRoutePathsRevocation),
					wicket.DiscoveryDeviceAuthorizationEndpoint: "~/" + wicket.ProtocolRoutePathsDeviceAuthorization,
					wicket.DiscoveryBackchannelLogoutSupported:  true,
				}
			},
			absent: []string{
				wicket.DiscoveryRevocationEndpoint,
				wicket.DiscoveryDeviceAuthorizationEndpoint,
				wicket.DiscoveryBackchannelLogoutSupported,
			},
		},
		{
			name: "custom entry under a generated key whose switch is off is withdrawn without its route",
			configure: func(o *config_options.WicketOptions) {
				o.Endpoints.EnableTokenRevocationEndpoint = false
				o.Discovery.CustomEntries = map[string]any{
					wicket.DiscoveryRevocationEndpoint: advertisementUrl(wicket.ProtocolRoutePathsRevocation),
				}
			},
			edit: func(d map[string]any) {
				// the generator skips the key, so the custom value is the one in the document
				d[wicket.DiscoveryRevocationEndpoint] = advertisementUrl(wicket.ProtocolRoutePathsRevocation)
			},
			absent: []string{wicket.DiscoveryRevocationEndpoint},
		},
		{
			name: "custom grant types decoded from configuration lose device_code",
			configure: func(o *config_options.WicketOptions) {
				o.Discovery.ShowGrantTypes = false
				o.Discovery.CustomEntries = map[string]any{
					wicket.DiscoveryGrantTypesSupported: []any{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode, 7},
				}
			},
			edit: func(d map[string]any) {
				d[wicket.DiscoveryGrantTypesSupported] = []any{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode, 7}
			},
			values: map[string]any{
				wicket.DiscoveryGrantTypesSupported: []any{wicket.GrantTypeAuthorizationCode, 7},
			},
		},
		{
			name: "endpoint values a client cannot resolve or with a differently cased host",
			edit: func(d map[string]any) {
				d[wicket.DiscoveryRevocationEndpoint] = strings.ToUpper(advertisementBaseUrl) + "/" + wicket.ProtocolRoutePathsRevocation
				d[wicket.DiscoveryDeviceAuthorizationEndpoint] = "~/" + wicket.ProtocolRoutePathsDeviceAuthorization
				d[wicket.DiscoveryIntrospectionEndpoint] = strings.ToUpper(advertisementBaseUrl) + "/" + wicket.ProtocolRoutePathsIntrospection
			},
			absent: []string{
				wicket.DiscoveryRevocationEndpoint,
				wicket.DiscoveryDeviceAuthorizationEndpoint,
			},
			present: []string{wicket.DiscoveryIntrospectionEndpoint},
		},
		{
			name:      "mutual TLS aliases decoded as a generic map are pruned entry by entry",
			mutualTls: true,
			configure: func(o *config_options.WicketOptions) { o.MutualTls.Enabled = true },
			assembly: func(a discoveryAssembly) discoveryAssembly {
				a.authenticationMethods = append(a.authenticationMethods, wicket.EndpointAuthenticationMethodsTlsClientAuth)
				a.endpointPaths = append(a.endpointPaths,
					"/"+wicket.ProtocolRoutePathsMtlsIntrospection,
					"/"+wicket.ProtocolRoutePathsMtlsRevocation,
				)
				return a
			},
			edit: func(d map[string]any) {
				d[wicket.DiscoveryMtlsEndpointAliases] = map[string]any{
					// route not registered
					wicket.DiscoveryTokenEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsToken),
					// primary endpoint withdrawn
					wicket.DiscoveryRevocationEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsRevocation),
					// not a URL
					wicket.DiscoveryUserInfoEndpoint:      42,
					wicket.DiscoveryIntrospectionEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsIntrospection),
				}
			},
			values: map[string]any{
				wicket.DiscoveryMtlsEndpointAliases: map[string]any{
					wicket.DiscoveryIntrospectionEndpoint: advertisementUrl(wicket.ProtocolRoutePathsMtlsIntrospection),
				},
			},
			authMethods: []string{
				wicket.EndpointAuthenticationMethodsBasicAuthentication,
				wicket.EndpointAuthenticationMethodsPostBody,
				wicket.EndpointAuthenticationMethodsTlsClientAuth,
			},
			wantWarnings: 1,
		},
		{
			name: "host registration endpoint under the base URL is kept",
			configure: func(o *config_options.WicketOptions) {
				o.Discovery.CustomEntries = map[string]any{
					wicket.DiscoveryRegistrationEndpoint: advertisementBaseUrl + "/connect/register",
				}
			},
			edit: func(d map[string]any) {
				d[wicket.DiscoveryRegistrationEndpoint] = advertisementBaseUrl + "/connect/register"
			},
			values: map[string]any{
				wicket.DiscoveryRegistrationEndpoint: advertisementBaseUrl + "/connect/register",
			},
		},
		{
			name: "external endpoint URL is kept",
			edit: func(d map[string]any) {
				d[wicket.DiscoveryRegistrationEndpoint] = "https://elsewhere.test/connect/register"
				d["lookalike_endpoint"] = advertisementBaseUrl + ".elsewhere.test/connect/register"
			},
			values: map[string]any{
				wicket.DiscoveryRegistrationEndpoint: "https://elsewhere.test/connect/register",
				"lookalike_endpoint":                 advertisementBaseUrl + ".elsewhere.test/connect/register",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			if tt.configure != nil {
				tt.configure(options)
			}
			assembly := defaultAssembly()
			if tt.assembly != nil {
				assembly = tt.assembly(assembly)
			}
			document := generatedDocument(tt.mutualTls)
			if tt.edit != nil {
				tt.edit(document)
			}
			logger, logs := newRecordingLogger()

			filterDiscoveryAdvertisement(document, advertisementBaseUrl+"/", options, assembly, logger)

			for _, key := range tt.present {
				if _, ok := document[key]; !ok {
					t.Errorf("%s missing from filtered document", key)
				}
			}
			for _, key := range tt.absent {
				if value, ok := document[key]; ok {
					t.Errorf("%s = %v, want it withdrawn", key, value)
				}
			}
			for key, want := range tt.values {
				got, ok := document[key]
				if !ok {
					t.Errorf("%s missing, want %v", key, want)
					continue
				}
				if !equalJson(t, got, want) {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
			if tt.grantTypes != nil {
				if got := document[wicket.DiscoveryGrantTypesSupported]; !equalJson(t, got, tt.grantTypes) {
					t.Errorf("grant types = %v, want %v", got, tt.grantTypes)
				}
			}
			if tt.authMethods != nil {
				if got := document[wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported]; !equalJson(t, got, tt.authMethods) {
					t.Errorf("auth methods = %v, want %v", got, tt.authMethods)
				}
			}
			if got := strings.Count(logs.String(), "level=WARN"); got != tt.wantWarnings {
				t.Errorf("warnings = %d, want %d: %s", got, tt.wantWarnings, logs.String())
			}
		})
	}
}

// switchedOffDiscoveryCase describes one Endpoints.Enable* switch for the
// switch rule matrix: the endpoint key, its registered route and the
// capability keys that depend on it.
type switchedOffDiscoveryCase struct {
	name         string
	disable      func(*config_options.EndpointsOptions)
	endpointKey  string
	route        string
	capabilities map[string]any
}

var switchedOffDiscoveryCases = []switchedOffDiscoveryCase{
	{
		name:        "authorize",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableAuthorizeEndpoint = false },
		endpointKey: wicket.DiscoveryAuthorizationEndpoint,
		route:       wicket.ProtocolRoutePathsAuthorize,
		capabilities: map[string]any{
			wicket.DiscoveryRequestParameterSupported:               true,
			wicket.DiscoveryRequestObjectSigningAlgorithmsSupported: []string{wicket.SecurityAlgorithmsRsaSha256},
			wicket.DiscoveryRequestUriParameterSupported:            true,
		},
	},
	{
		name:        "token",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableTokenEndpoint = false },
		endpointKey: wicket.DiscoveryTokenEndpoint,
		route:       wicket.ProtocolRoutePathsToken,
	},
	{
		name:        "userinfo",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableUserInfoEndpoint = false },
		endpointKey: wicket.DiscoveryUserInfoEndpoint,
		route:       wicket.ProtocolRoutePathsUserInfo,
	},
	{
		name:        "check session",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableCheckSessionEndpoint = false },
		endpointKey: wicket.DiscoveryCheckSessionIframe,
		route:       wicket.ProtocolRoutePathsCheckSession,
	},
	{
		name:        "revocation",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableTokenRevocationEndpoint = false },
		endpointKey: wicket.DiscoveryRevocationEndpoint,
		route:       wicket.ProtocolRoutePathsRevocation,
	},
	{
		name:        "introspection",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableIntrospectionEndpoint = false },
		endpointKey: wicket.DiscoveryIntrospectionEndpoint,
		route:       wicket.ProtocolRoutePathsIntrospection,
	},
	{
		name:        "device authorization",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableDeviceAuthorizationEndpoint = false },
		endpointKey: wicket.DiscoveryDeviceAuthorizationEndpoint,
		route:       wicket.ProtocolRoutePathsDeviceAuthorization,
	},
	{
		name:        "end session",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableEndSessionEndpoint = false },
		endpointKey: wicket.DiscoveryEndSessionEndpoint,
		route:       wicket.ProtocolRoutePathsEndSession,
		capabilities: map[string]any{
			wicket.DiscoveryFrontChannelLogoutSupported:        true,
			wicket.DiscoveryFrontChannelLogoutSessionSupported: true,
			wicket.DiscoveryBackchannelLogoutSupported:         true,
			wicket.DiscoveryBackchannelLogoutSessionSupported:  true,
		},
	},
	{
		name:        "backchannel authentication",
		disable:     func(e *config_options.EndpointsOptions) { e.EnableBackchannelAuthenticationEndpoint = false },
		endpointKey: wicket.DiscoveryBackchannelAuthenticationEndpoint,
		route:       wicket.ProtocolRoutePathsBackchannelAuthentication,
		capabilities: map[string]any{
			wicket.DiscoveryBackchannelTokenDeliveryModesSupported: []string{"poll"},
			wicket.DiscoveryBackchannelUserCodeParameterSupported:  true,
		},
	},
}

// TestFilterDiscoveryAdvertisementWithdrawsSwitchedOffEndpoints checks every
// Endpoints.Enable* switch against custom entries under its keys: while the
// switch is off the generator skips the keys, the custom values land in the
// document and the filter withdraws them whatever their shape, except
// request_uri_parameter_supported, which is written false; while it is on the
// generated values stay.
func TestFilterDiscoveryAdvertisementWithdrawsSwitchedOffEndpoints(t *testing.T) {
	t.Parallel()

	// every route registered, with a delivering back-channel logout service,
	// so that only the switch rule can withdraw the keys.
	assembly := func() discoveryAssembly {
		paths := slices.Clone(registeredEndpointPaths)
		paths = append(paths,
			"/"+wicket.ProtocolRoutePathsRevocation,
			"/"+wicket.ProtocolRoutePathsDeviceAuthorization,
		)
		return discoveryAssembly{
			endpointPaths:     paths,
			backChannelLogout: markedBackChannelLogout{delivers: true},
		}
	}

	for _, tc := range switchedOffDiscoveryCases {
		values := map[string]any{
			"relative":        "~/" + tc.route,
			"local absolute":  advertisementUrl(tc.route),
			"external":        "https://elsewhere.example/x",
			"external cased":  "HTTPS://ELSEWHERE.EXAMPLE/" + tc.route,
			"unresolved path": "/" + tc.route,
			// only the switch rule withdraws a value that is not a string
			"non-string": true,
		}
		for shape, value := range values {
			t.Run(tc.name+" off with "+shape+" custom endpoint", func(t *testing.T) {
				t.Parallel()

				options := config_options.NewWicketOptions()
				options.ServerSideSessions.Enabled = true
				options.Endpoints.EnableJwtRequestUri = true
				tc.disable(options.Endpoints)
				options.Discovery.CustomEntries = map[string]any{tc.endpointKey: value}
				for key, capability := range tc.capabilities {
					options.Discovery.CustomEntries[key] = capability
				}
				document := generatedDocument(false)
				delete(document, tc.endpointKey)
				for key := range tc.capabilities {
					delete(document, key)
				}
				// the generator skips the keys, so the custom values land
				for key, custom := range options.Discovery.CustomEntries {
					if raw, ok := custom.(string); ok && strings.HasPrefix(raw, "~/") {
						custom = advertisementBaseUrl + "/" + strings.TrimPrefix(raw, "~/")
					}
					document[key] = custom
				}

				filterDiscoveryAdvertisement(document, advertisementBaseUrl, options, assembly(), quietLogger())

				for key := range options.Discovery.CustomEntries {
					got, ok := document[key]
					if key == wicket.DiscoveryRequestUriParameterSupported {
						// an omitted key means true, so it is written false
						// whatever the custom entry says
						if !ok || got != false {
							t.Errorf("%s = %v (present %v), want false while the switch is off", key, got, ok)
						}
						continue
					}
					if ok {
						t.Errorf("%s = %v, want it withdrawn while the switch is off", key, got)
					}
				}
			})
		}

		t.Run(tc.name+" on keeps the generated values", func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			options.ServerSideSessions.Enabled = true
			options.Endpoints.EnableJwtRequestUri = true
			options.Discovery.CustomEntries = map[string]any{tc.endpointKey: "https://elsewhere.example/x"}
			for key := range tc.capabilities {
				options.Discovery.CustomEntries[key] = "custom"
			}
			document := generatedDocument(false)
			// the generator writes the keys and discards the custom values
			generated := map[string]any{tc.endpointKey: advertisementUrl(tc.route)}
			for key, capability := range tc.capabilities {
				generated[key] = capability
				document[key] = capability
			}
			document[tc.endpointKey] = advertisementUrl(tc.route)

			filterDiscoveryAdvertisement(document, advertisementBaseUrl, options, assembly(), quietLogger())

			for key, want := range generated {
				got, ok := document[key]
				if !ok {
					t.Errorf("%s missing, want the generated %v", key, want)
					continue
				}
				if !equalJson(t, got, want) {
					t.Errorf("%s = %v, want the generated %v", key, got, want)
				}
			}
		})
	}

	// OpenID Connect Discovery 1.0 section 3 reads an omitted
	// request_uri_parameter_supported as true, so the JWT request URI and
	// authorize switches write false rather than withdrawing the key.
	for _, tc := range []struct {
		name      string
		authorize bool
		jwtUri    bool
		custom    bool
		want      bool
	}{
		{name: "default", authorize: true, want: false},
		{name: "jwt request uri off overrides a custom true", authorize: true, custom: true, want: false},
		{name: "jwt request uri on keeps the generated true", authorize: true, jwtUri: true, want: true},
		{name: "authorize and jwt request uri off", want: false},
		{name: "authorize off and jwt request uri on", jwtUri: true, want: false},
		{name: "authorize off overrides a custom true", jwtUri: true, custom: true, want: false},
	} {
		t.Run("request_uri_parameter_supported "+tc.name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			options.Endpoints.EnableAuthorizeEndpoint = tc.authorize
			options.Endpoints.EnableJwtRequestUri = tc.jwtUri
			if tc.custom {
				options.Discovery.CustomEntries = map[string]any{wicket.DiscoveryRequestUriParameterSupported: true}
			}
			document := generatedDocument(false)
			document[wicket.DiscoveryRequestParameterSupported] = true
			if !tc.authorize {
				delete(document, wicket.DiscoveryAuthorizationEndpoint)
				delete(document, wicket.DiscoveryRequestParameterSupported)
			}
			// the generator writes true only while both switches are on; a
			// custom entry lands while it does not
			if (tc.authorize && tc.jwtUri) || tc.custom {
				document[wicket.DiscoveryRequestUriParameterSupported] = true
			}

			filterDiscoveryAdvertisement(document, advertisementBaseUrl, options, assembly(), quietLogger())

			got, ok := document[wicket.DiscoveryRequestUriParameterSupported]
			if !ok || got != tc.want {
				t.Errorf("%s = %v (present %v), want %v", wicket.DiscoveryRequestUriParameterSupported, got, ok, tc.want)
			}
			if _, ok := document[wicket.DiscoveryAuthorizationEndpoint]; ok != tc.authorize {
				t.Errorf("%s present = %v, want %v", wicket.DiscoveryAuthorizationEndpoint, ok, tc.authorize)
			}
			if _, ok := document[wicket.DiscoveryRequestParameterSupported]; ok != tc.authorize {
				t.Errorf("%s present = %v, want %v", wicket.DiscoveryRequestParameterSupported, ok, tc.authorize)
			}
		})
	}

	t.Run("nil endpoints options skip the switch rule", func(t *testing.T) {
		t.Parallel()

		options := config_options.NewWicketOptions()
		options.Endpoints = nil
		document := generatedDocument(false)
		document[wicket.DiscoveryRequestUriParameterSupported] = true

		filterDiscoveryAdvertisement(document, advertisementBaseUrl, options, assembly(), quietLogger())

		if got, ok := document[wicket.DiscoveryRequestUriParameterSupported]; !ok || got != true {
			t.Errorf("%s = %v (present %v), want the seeded true", wicket.DiscoveryRequestUriParameterSupported, got, ok)
		}
	})
}

// TestFilterDiscoveryAdvertisementWithdrawsSwitchesBeforeTheGrantRules pins
// the order of the rules: the switch rule withdraws a custom endpoint entry
// before the device_code and CIBA grant rules look for that endpoint, so the
// grant leaves a custom grant list even though the entry pointed at a
// registered route or at an external URL.
func TestFilterDiscoveryAdvertisementWithdrawsSwitchesBeforeTheGrantRules(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		disable     func(*config_options.EndpointsOptions)
		endpointKey string
		route       string
		grant       string
	}{
		{
			name:        "device authorization",
			disable:     func(e *config_options.EndpointsOptions) { e.EnableDeviceAuthorizationEndpoint = false },
			endpointKey: wicket.DiscoveryDeviceAuthorizationEndpoint,
			route:       wicket.ProtocolRoutePathsDeviceAuthorization,
			grant:       wicket.GrantTypeDeviceCode,
		},
		{
			name:        "backchannel authentication",
			disable:     func(e *config_options.EndpointsOptions) { e.EnableBackchannelAuthenticationEndpoint = false },
			endpointKey: wicket.DiscoveryBackchannelAuthenticationEndpoint,
			route:       wicket.ProtocolRoutePathsBackchannelAuthentication,
			grant:       wicket.GrantTypeBackchannelAuthentication,
		},
	} {
		for shape, entry := range map[string]struct{ custom, document string }{
			"local relative": {custom: "~/" + tc.route, document: advertisementUrl(tc.route)},
			"external":       {custom: "https://elsewhere.example/" + tc.route, document: "https://elsewhere.example/" + tc.route},
		} {
			t.Run(tc.name+" with "+shape+" custom endpoint", func(t *testing.T) {
				t.Parallel()

				grants := []any{wicket.GrantTypeAuthorizationCode, tc.grant, wicket.GrantTypeRefreshToken}
				options := config_options.NewWicketOptions()
				options.Discovery.ShowGrantTypes = false
				tc.disable(options.Endpoints)
				options.Discovery.CustomEntries = map[string]any{
					tc.endpointKey:                      entry.custom,
					wicket.DiscoveryGrantTypesSupported: grants,
				}
				document := generatedDocument(false)
				document[tc.endpointKey] = entry.document
				document[wicket.DiscoveryGrantTypesSupported] = slices.Clone(grants)
				paths := append(slices.Clone(registeredEndpointPaths), "/"+wicket.ProtocolRoutePathsDeviceAuthorization)

				filterDiscoveryAdvertisement(document, advertisementBaseUrl, options, discoveryAssembly{endpointPaths: paths}, quietLogger())

				if got, ok := document[tc.endpointKey]; ok {
					t.Errorf("%s = %v, want it withdrawn", tc.endpointKey, got)
				}
				want := []any{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeRefreshToken}
				if got := document[wicket.DiscoveryGrantTypesSupported]; !equalJson(t, got, want) {
					t.Errorf("grant types = %v, want %v", got, want)
				}
			})
		}
	}
}

// TestEndpointSwitchKeysCoverEveryEndpointSwitch keeps endpointSwitchKeys in
// step with the generator and the options: every key is a generated key, and
// every Endpoints.Enable* switch except the discovery one has exactly the
// entries that read it.
func TestEndpointSwitchKeysCoverEveryEndpointSwitch(t *testing.T) {
	t.Parallel()

	for _, entry := range endpointSwitchKeys {
		for _, key := range entry.keys {
			if _, ok := generatedDiscoveryKeys[key]; !ok {
				t.Errorf("endpointSwitchKeys holds %q which is not in generatedDiscoveryKeys", key)
			}
		}
	}

	allOn := func() *config_options.EndpointsOptions {
		endpoints := &config_options.EndpointsOptions{}
		value := reflect.ValueOf(endpoints).Elem()
		for i := 0; i < value.NumField(); i++ {
			if value.Field(i).Kind() == reflect.Bool {
				value.Field(i).SetBool(true)
			}
		}
		return endpoints
	}
	for i, entry := range endpointSwitchKeys {
		if !entry.enabled(allOn()) {
			t.Errorf("endpointSwitchKeys[%d] %v reports disabled with every switch on", i, entry.keys)
		}
	}

	fields := reflect.TypeOf(config_options.EndpointsOptions{})
	for i := 0; i < fields.NumField(); i++ {
		field := fields.Field(i)
		if field.Type.Kind() != reflect.Bool || !strings.HasPrefix(field.Name, "Enable") || field.Name == "EnableDiscoveryEndpoint" {
			continue
		}
		endpoints := allOn()
		reflect.ValueOf(endpoints).Elem().Field(i).SetBool(false)
		disabled := 0
		for _, entry := range endpointSwitchKeys {
			if !entry.enabled(endpoints) {
				disabled++
			}
		}
		if disabled != 1 {
			t.Errorf("%s off disables %d endpointSwitchKeys entries, want exactly 1", field.Name, disabled)
		}
	}
}

func TestFilterDiscoveryAdvertisementDropsTheCibaGrantWithoutItsEndpoint(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		list   any
		want   any
		enable bool
	}{
		{
			name: "custom list decoded from configuration",
			list: []any{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeBackchannelAuthentication, 7},
			want: []any{wicket.GrantTypeAuthorizationCode, 7},
		},
		{
			name: "string list",
			list: []string{wicket.GrantTypeBackchannelAuthentication, wicket.GrantTypeRefreshToken},
			want: []string{wicket.GrantTypeRefreshToken},
		},
		{
			name:   "endpoint switched on keeps the grant",
			list:   []string{wicket.GrantTypeBackchannelAuthentication, wicket.GrantTypeRefreshToken},
			want:   []string{wicket.GrantTypeBackchannelAuthentication, wicket.GrantTypeRefreshToken},
			enable: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			options.Discovery.ShowGrantTypes = false
			options.Endpoints.EnableBackchannelAuthenticationEndpoint = tc.enable
			options.Discovery.CustomEntries = map[string]any{wicket.DiscoveryGrantTypesSupported: tc.list}
			document := generatedDocument(false)
			document[wicket.DiscoveryGrantTypesSupported] = tc.list
			if !tc.enable {
				delete(document, wicket.DiscoveryBackchannelAuthenticationEndpoint)
			}

			filterDiscoveryAdvertisement(document, advertisementBaseUrl, options, discoveryAssembly{
				endpointPaths: slices.Clone(registeredEndpointPaths),
			}, quietLogger())

			if got := document[wicket.DiscoveryGrantTypesSupported]; !equalJson(t, got, tc.want) {
				t.Errorf("grant types = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFilterDiscoveryAdvertisementLeavesSourceListsIntact(t *testing.T) {
	t.Parallel()

	grantTypes := []string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode, wicket.GrantTypeRefreshToken}
	methods := []string{wicket.EndpointAuthenticationMethodsTlsClientAuth, wicket.EndpointAuthenticationMethodsPostBody}
	document := map[string]any{
		wicket.DiscoveryGrantTypesSupported:                         grantTypes,
		wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported: methods,
	}

	filterDiscoveryAdvertisement(document, advertisementBaseUrl, config_options.NewWicketOptions(), discoveryAssembly{}, quietLogger())

	if !slices.Equal(grantTypes, []string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeDeviceCode, wicket.GrantTypeRefreshToken}) {
		t.Fatalf("source grant types mutated: %v", grantTypes)
	}
	if !slices.Equal(methods, []string{wicket.EndpointAuthenticationMethodsTlsClientAuth, wicket.EndpointAuthenticationMethodsPostBody}) {
		t.Fatalf("source auth methods mutated: %v", methods)
	}
}

func TestDiscoveryHandlerFiltersGeneratedDocument(t *testing.T) {
	t.Parallel()

	options := config_options.NewWicketOptions()
	handler := NewDiscoveryHandler(
		&fakeDiscoveryResponseGenerator{document: generatedDocument(false)},
		&fakeServerUrls{base: advertisementBaseUrl},
		&fakeIssuerNameService{issuer: advertisementBaseUrl},
		options,
		registeredEndpointPaths,
		noOpBackChannelLogout{},
		nil,
		quietLogger(),
	)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, advertisementBaseUrl+wicket.ProtocolRoutePathsDiscoveryConfiguration, nil)
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	for _, key := range []string{
		wicket.DiscoveryRevocationEndpoint,
		wicket.DiscoveryDeviceAuthorizationEndpoint,
		wicket.DiscoveryBackchannelLogoutSupported,
	} {
		if _, ok := document[key]; ok {
			t.Errorf("%s served by the handler, want it withdrawn", key)
		}
	}
	if _, ok := document[wicket.DiscoveryTokenEndpoint]; !ok {
		t.Errorf("%s missing from the served document", wicket.DiscoveryTokenEndpoint)
	}
}

type fakeSecretsListParser struct{ methods []string }

func (p fakeSecretsListParser) Parse(*http.Request) (*models.ParsedSecret, error) { return nil, nil }

func (p fakeSecretsListParser) GetAvailableAuthenticationMethods() []string {
	return slices.Clone(p.methods)
}

func TestDiscoveryHandlerWiresTheAssemblyCapabilities(t *testing.T) {
	t.Parallel()

	options := config_options.NewWicketOptions()
	options.MutualTls.Enabled = true
	handler := NewDiscoveryHandler(
		&fakeDiscoveryResponseGenerator{document: generatedDocument(true)},
		&fakeServerUrls{base: advertisementBaseUrl},
		&fakeIssuerNameService{issuer: advertisementBaseUrl},
		options,
		registeredEndpointPaths,
		markedBackChannelLogout{delivers: true},
		fakeSecretsListParser{methods: []string{
			wicket.EndpointAuthenticationMethodsBasicAuthentication,
			wicket.EndpointAuthenticationMethodsPostBody,
			wicket.EndpointAuthenticationMethodsTlsClientAuth,
			wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
		}},
		quietLogger(),
	)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, advertisementBaseUrl+wicket.ProtocolRoutePathsDiscoveryConfiguration, nil)
	if err := handler.Process(recorder, request); err != nil {
		t.Fatalf("Process: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}

	methods, _ := document[wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported].([]any)
	for _, method := range []string{
		wicket.EndpointAuthenticationMethodsTlsClientAuth,
		wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
	} {
		if !slices.Contains(methods, any(method)) {
			t.Errorf("%s missing from %s = %v", method, wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported, methods)
		}
	}
	for _, key := range []string{
		wicket.DiscoveryTlsClientCertificateBoundAccessTokens,
		wicket.DiscoveryBackchannelLogoutSupported,
		wicket.DiscoveryBackchannelLogoutSessionSupported,
	} {
		if value, ok := document[key]; !ok || value != true {
			t.Errorf("%s = %v, want true", key, value)
		}
	}
}

func equalJson(t *testing.T, got any, want any) bool {
	t.Helper()
	left, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal %v: %v", got, err)
	}
	right, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal %v: %v", want, err)
	}
	return bytes.Equal(left, right)
}

// TestGeneratedDiscoveryKeysMatchTheGenerator keeps the generated key set in
// step with the keys the discovery generator writes: every
// entries[wicket.Discovery*] assignment in the generator source.
func TestGeneratedDiscoveryKeysMatchTheGenerator(t *testing.T) {
	t.Parallel()

	constants := discoveryConstantValues(t)

	generator, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "responses", "impl", "discovery_response_generator.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse discovery generator: %v", err)
	}
	want := map[string]struct{}{}
	ast.Inspect(generator, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range assign.Lhs {
			index, ok := lhs.(*ast.IndexExpr)
			if !ok {
				continue
			}
			target, ok := index.X.(*ast.Ident)
			if !ok || target.Name != "entries" {
				continue
			}
			selector, ok := index.Index.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			pkg, ok := selector.X.(*ast.Ident)
			if !ok || pkg.Name != "wicket" || !strings.HasPrefix(selector.Sel.Name, "Discovery") {
				continue
			}
			value, ok := constants[selector.Sel.Name]
			if !ok {
				t.Fatalf("generator writes wicket.%s which is not a string constant in constants.go", selector.Sel.Name)
			}
			want[value] = struct{}{}
		}
		return true
	})
	if len(want) == 0 {
		t.Fatal("no entries[wicket.Discovery*] assignments found in the discovery generator")
	}
	for key := range want {
		if _, ok := generatedDiscoveryKeys[key]; !ok {
			t.Errorf("generatedDiscoveryKeys misses %q which the generator writes", key)
		}
	}
	for key := range generatedDiscoveryKeys {
		if _, ok := want[key]; !ok {
			t.Errorf("generatedDiscoveryKeys holds %q which the generator never writes", key)
		}
	}
}

// discoveryConstantValues maps the names of the wicket.Discovery* string
// constants to their values.
func discoveryConstantValues(t *testing.T) map[string]string {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "constants.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse constants.go: %v", err)
	}
	values := map[string]string{}
	for _, decl := range file.Decls {
		general, ok := decl.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, spec := range general.Specs {
			value := spec.(*ast.ValueSpec)
			for i, name := range value.Names {
				if !strings.HasPrefix(name.Name, "Discovery") || i >= len(value.Values) {
					continue
				}
				literal, ok := value.Values[i].(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					continue
				}
				unquoted, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatalf("unquote %s: %v", name.Name, err)
				}
				values[name.Name] = unquoted
			}
		}
	}
	return values
}
