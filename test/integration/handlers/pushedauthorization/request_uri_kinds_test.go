// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package pushedauthorization

import (
	"net/http"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/storage"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// TestPushedHandleAndReferenceAreIndependent checks a pushed handle, an
// unknown one and an https request_uri against both features.
func TestPushedHandleAndReferenceAreIndependent(t *testing.T) {
	t.Parallel()
	invalidRequest := wicket.AuthorizeErrorsInvalidRequest.Error()
	for _, tc := range []struct {
		name                           string
		reference, required, perClient bool
		https                          string
		fetches                        int64
	}{
		{"reference off", false, false, false, wicket.AuthorizeErrorsRequestUriNotSupported.Error(), 0},
		{"reference on", true, false, false, wicket.AuthorizeErrorsInvalidRequestUri.Error(), 1},
		{"push required of all clients", true, true, false, invalidRequest, 0},
		{"push required of the client", true, false, true, invalidRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := parClient
			transport := &countingTransport{}
			s := newScene(t, sceneOptions{options: pushedauth.Options{RequireForAllClients: tc.required}, configure: func(p *integration_common.WicketPipeline) {
				godi.GetRequired[*config_options.WicketOptions](p.Root).Endpoints.EnableJwtRequestUri = tc.reference
				p.Root.ServerConfig().SetJwtRequestUriHttpClient(&http.Client{Transport: transport})
				for _, c := range p.Clients {
					if c.ClientId == client {
						c.RequirePushedAuthorizationRequests = tc.perClient
					}
				}
			}})
			s.login()
			if o := s.authorize(s.authorizeUrl(client, s.push(client))); o.code == "" {
				t.Fatalf("pushed handle: %+v", o)
			}
			if o := s.authorize(s.authorizeUrl(client, storage.PushedAuthorizationRequestURIPrefix+"never-pushed")); o.pageError != wicket.AuthorizeErrorsInvalidRequestUri.Error() {
				t.Fatalf("unknown handle: %+v", o)
			}
			if n := transport.calls.Load(); n != 0 {
				t.Fatalf("%d fetches for pushed handles", n)
			}
			values := authorizationParameters(client)
			values.Set(wicket.AuthorizeRequestRequestUri, "https://rp.example/request.jwt")
			if r := s.postForm("/"+wicket.ProtocolRoutePathsPushedAuthorization, values, client, nil); r.status != http.StatusBadRequest || r.field("error") != invalidRequest {
				t.Fatalf("push with a request_uri: %d %s", r.status, r.body)
			}
			if o := s.authorize(s.authorizeUrl(client, "https://rp.example/request.jwt")); o.pageError != tc.https {
				t.Fatalf("https request_uri: %+v, want %s", o, tc.https)
			}
			if n := transport.calls.Load(); n != tc.fetches {
				t.Fatalf("%d fetches, want %d", n, tc.fetches)
			}
			values = authorizationParameters(client)
			values.Set(wicket.AuthorizeRequestRequest, "not-a-jwt")
			if r := s.postForm("/"+wicket.ProtocolRoutePathsPushedAuthorization, values, client, nil); r.field("error") != wicket.AuthorizeErrorsInvalidRequestObject.Error() {
				t.Fatalf("push with an invalid request object: %s", r.body)
			}
		})
	}
}
