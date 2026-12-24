// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

// Pins the endpoints the composition root registers: their names, paths,
// number and order. The order follows the di/dsl_*.go file names, then the
// declaration order inside each file.

import (
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/hosting"
)

func TestEndpointRegistrations(t *testing.T) {
	want := []struct {
		name string
		path string
	}{
		// dsl_authorization_server_metadata.go
		{wicket.EndpointNamesAuthorizationServerMetadata, "/.well-known/oauth-authorization-server"},
		// dsl_client_certificate.go
		{wicket.EndpointNamesToken, "/connect/mtls/token"},
		{wicket.EndpointNamesRevocation, "/connect/mtls/revocation"},
		{wicket.EndpointNamesIntrospection, "/connect/mtls/introspect"},
		{wicket.EndpointNamesDeviceAuthorization, "/connect/mtls/deviceauthorization"},
		// dsl_core.go
		{wicket.EndpointNamesAuthorize, "/connect/authorize"},
		{wicket.EndpointNamesAuthorize, "/connect/authorize/callback"},
		{wicket.EndpointNamesToken, "/connect/token"},
		{wicket.EndpointNamesDiscovery, "/.well-known/openid-configuration"},
		{wicket.EndpointNamesDiscovery, "/.well-known/openid-configuration/jwks"},
		{wicket.EndpointNamesCheckSession, "/connect/checksession"},
		{wicket.EndpointNamesBackchannelAuthentication, "/connect/ciba"},
		{wicket.EndpointNamesRevocation, "/connect/revocation"},
		{wicket.EndpointNamesDeviceAuthorization, "/connect/deviceauthorization"},
		{wicket.EndpointNamesIntrospection, "/connect/introspect"},
		{wicket.EndpointNamesUserInfo, "/connect/userinfo"},
		{wicket.EndpointNamesEndSession, "/connect/endsession"},
		{wicket.EndpointNamesEndSession, "/connect/endsession/callback"},
		// dsl_pushed_authorization.go
		{wicket.EndpointNamesPushedAuthorizationRequest, "/connect/pushedauthorization"},
		{wicket.EndpointNamesPushedAuthorizationRequest, "/connect/mtls/pushedauthorization"},
		// dsl_registration_endpoint.go
		{wicket.EndpointNamesClientRegistration, "/connect/register"},
	}

	root, err := NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	got := godi.GetServices[*hosting.Endpoint](root)
	for i, ep := range got {
		if ep == nil {
			t.Errorf("endpoint %d is nil", i)
			continue
		}
		if i >= len(want) {
			t.Errorf("endpoint %d {Name: %q, Path: %q} is not in the table; add it", i, ep.Name, ep.Path)
			continue
		}
		if ep.Name != want[i].name || ep.Path != want[i].path {
			t.Errorf("endpoint %d = {Name: %q, Path: %q}, want {Name: %q, Path: %q}", i, ep.Name, ep.Path, want[i].name, want[i].path)
		}
	}
	for _, missing := range want[min(len(got), len(want)):] {
		t.Errorf("endpoint {Name: %q, Path: %q} is not registered", missing.name, missing.path)
	}
}
