// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

// DW-121 guard: pins the generated *hosting.Endpoint accessor numbering.
//
// godi-gen emits one accessor per AddSingletonFactory[*hosting.Endpoint]
// registration: the first is Ptr_Endpoint, the rest Ptr_Endpoint__2..__N.
// The suffix order follows the sort order of the di/dsl_*.go file names
// (then the declaration order inside each file), so adding or renaming a
// DSL file silently shifts every later __N onto a different endpoint.
// fb282c5 preserved the numbering by renaming one file
// (dsl_client_registration.go -> dsl_registration_endpoint.go); this test
// makes any future shift turn red.

import (
	"reflect"
	"regexp"
	"slices"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/hosting"
)

const endpointNumberingSyncHint = "the generated Ptr_Endpoint__N numbering changed (it follows di/dsl_*.go file-name order): " +
	"同步调整 di/endpoint_accessor_numbering_test.go 的映射表, and check every caller that depends on the numbering " +
	"through the exported (*di.Root).Ptr_Endpoint / Ptr_Endpoint__N accessors"

func TestGeneratedEndpointAccessorNumbering(t *testing.T) {
	cases := []struct {
		accessor string
		get      func(*Root) *hosting.Endpoint
		name     string
		path     string
	}{
		// dsl_authorization_server_metadata.go
		{"Ptr_Endpoint", (*Root).Ptr_Endpoint, wicket.EndpointNamesAuthorizationServerMetadata, "/.well-known/oauth-authorization-server"},
		// dsl_client_certificate.go
		{"Ptr_Endpoint__2", (*Root).Ptr_Endpoint__2, wicket.EndpointNamesToken, "/connect/mtls/token"},
		{"Ptr_Endpoint__3", (*Root).Ptr_Endpoint__3, wicket.EndpointNamesRevocation, "/connect/mtls/revocation"},
		{"Ptr_Endpoint__4", (*Root).Ptr_Endpoint__4, wicket.EndpointNamesIntrospection, "/connect/mtls/introspect"},
		{"Ptr_Endpoint__5", (*Root).Ptr_Endpoint__5, wicket.EndpointNamesDeviceAuthorization, "/connect/mtls/deviceauthorization"},
		// dsl_core.go
		{"Ptr_Endpoint__6", (*Root).Ptr_Endpoint__6, wicket.EndpointNamesAuthorize, "/connect/authorize"},
		{"Ptr_Endpoint__7", (*Root).Ptr_Endpoint__7, wicket.EndpointNamesAuthorize, "/connect/authorize/callback"},
		{"Ptr_Endpoint__8", (*Root).Ptr_Endpoint__8, wicket.EndpointNamesToken, "/connect/token"},
		{"Ptr_Endpoint__9", (*Root).Ptr_Endpoint__9, wicket.EndpointNamesDiscovery, "/.well-known/openid-configuration"},
		{"Ptr_Endpoint__10", (*Root).Ptr_Endpoint__10, wicket.EndpointNamesDiscovery, "/.well-known/openid-configuration/jwks"},
		{"Ptr_Endpoint__11", (*Root).Ptr_Endpoint__11, wicket.EndpointNamesCheckSession, "/connect/checksession"},
		{"Ptr_Endpoint__12", (*Root).Ptr_Endpoint__12, wicket.EndpointNamesBackchannelAuthentication, "/connect/ciba"},
		{"Ptr_Endpoint__13", (*Root).Ptr_Endpoint__13, wicket.EndpointNamesRevocation, "/connect/revocation"},
		{"Ptr_Endpoint__14", (*Root).Ptr_Endpoint__14, wicket.EndpointNamesDeviceAuthorization, "/connect/deviceauthorization"},
		{"Ptr_Endpoint__15", (*Root).Ptr_Endpoint__15, wicket.EndpointNamesIntrospection, "/connect/introspect"},
		{"Ptr_Endpoint__16", (*Root).Ptr_Endpoint__16, wicket.EndpointNamesUserInfo, "/connect/userinfo"},
		{"Ptr_Endpoint__17", (*Root).Ptr_Endpoint__17, wicket.EndpointNamesEndSession, "/connect/endsession"},
		{"Ptr_Endpoint__18", (*Root).Ptr_Endpoint__18, wicket.EndpointNamesEndSession, "/connect/endsession/callback"},
		// dsl_pushed_authorization.go
		{"Ptr_Endpoint__19", (*Root).Ptr_Endpoint__19, wicket.EndpointNamesPushedAuthorizationRequest, "/connect/pushedauthorization"},
		{"Ptr_Endpoint__20", (*Root).Ptr_Endpoint__20, wicket.EndpointNamesPushedAuthorizationRequest, "/connect/mtls/pushedauthorization"},
		// dsl_registration_endpoint.go
		{"Ptr_Endpoint__21", (*Root).Ptr_Endpoint__21, wicket.EndpointNamesClientRegistration, "/connect/register"},
	}

	root, err := NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })

	for _, c := range cases {
		ep := c.get(root)
		if ep == nil {
			t.Errorf("%s returned nil endpoint; %s", c.accessor, endpointNumberingSyncHint)
			continue
		}
		if ep.Name != c.name || ep.Path != c.path {
			t.Errorf("%s = {Name: %q, Path: %q}, want {Name: %q, Path: %q}; %s",
				c.accessor, ep.Name, ep.Path, c.name, c.path, endpointNumberingSyncHint)
		}
	}

	registered := make([]string, 0, len(cases))
	for _, c := range cases {
		registered = append(registered, c.accessor)
	}

	// Every singleton endpoint registration adds an f_Ptr_Endpoint* field.
	fieldRe := regexp.MustCompile(`^f_Ptr_Endpoint(__[0-9]+)?$`)
	wantFields := make([]string, 0, len(registered))
	for _, a := range registered {
		wantFields = append(wantFields, "f_"+a)
	}
	var gotFields []string
	rootType := reflect.TypeFor[Root]()
	for i := range rootType.NumField() {
		if name := rootType.Field(i).Name; fieldRe.MatchString(name) {
			gotFields = append(gotFields, name)
		}
	}
	reportSetDiff(t, "Root field", gotFields, wantFields)

	// Every endpoint registration (any lifetime) adds an exported accessor.
	// Transient registrations show up as NewPtr_Endpoint*, which the table
	// never lists, so they always count as unregistered; any other new
	// registration shows up as an unlisted Ptr_Endpoint__N / f_Ptr_Endpoint__N.
	methodRe := regexp.MustCompile(`^(New)?Ptr_Endpoint(__[0-9]+)?$`)
	var gotMethods []string
	ptrType := reflect.TypeFor[*Root]()
	for i := range ptrType.NumMethod() {
		if name := ptrType.Method(i).Name; methodRe.MatchString(name) {
			gotMethods = append(gotMethods, name)
		}
	}
	reportSetDiff(t, "exported Root method", gotMethods, registered)
}

// reportSetDiff reports names present in got but not in want ("unregistered")
// and names in want but not in got ("missing").
func reportSetDiff(t *testing.T, kind string, got, want []string) {
	t.Helper()
	var unregistered, missing []string
	for _, g := range got {
		if !slices.Contains(want, g) {
			unregistered = append(unregistered, g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			missing = append(missing, w)
		}
	}
	if len(unregistered) > 0 {
		t.Errorf("unregistered %s(s) not in the numbering table: %v; %s", kind, unregistered, endpointNumberingSyncHint)
	}
	if len(missing) > 0 {
		t.Errorf("missing %s(s) listed in the numbering table: %v; %s", kind, missing, endpointNumberingSyncHint)
	}
}
