// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package pushedauthorization

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// DW-426: an error answering a pushed authorization request at the client's
// redirect URI carries the RFC 9207 iss parameter while
// EmitIssuerIdentificationResponseParameter is on, and none while it is off;
// the pushed request is consumed either way.
func TestPushedPromptNoneErrorCarriesIssuerPerSwitch(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{wicket.ResponseModesQuery, wicket.ResponseModesFragment} {
		for name, emit := range map[string]bool{"iss_on": true, "iss_off": false} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				t.Parallel()
				s := newScene(t, sceneOptions{configure: func(p *integration_common.WicketPipeline) {
					godi.GetRequired[*config_options.WicketOptions](p.Root).EmitIssuerIdentificationResponseParameter = emit
				}})

				parameters := authorizationParameters(parClient)
				parameters.Set(wicket.AuthorizeRequestPrompt, wicket.PromptModesNone)
				parameters.Set(wicket.AuthorizeRequestResponseMode, mode)
				r := s.postForm("/"+wicket.ProtocolRoutePathsPushedAuthorization, parameters, parClient, nil)
				if r.status != http.StatusCreated {
					t.Fatalf("push: status %d body %s", r.status, r.body)
				}
				requestURI := r.field("request_uri")

				// anonymous: prompt=none cannot sign in
				status, location := s.browse(s.authorizeUrl(parClient, requestURI))
				if status != http.StatusFound || !strings.HasPrefix(location, redirectUriOf(parClient)) {
					t.Fatalf("authorize answered %d to %q, want a redirect to the client", status, location)
				}
				parsed, err := url.Parse(location)
				if err != nil {
					t.Fatal(err)
				}
				values := parsed.Query()
				if mode == wicket.ResponseModesFragment {
					if values, err = url.ParseQuery(parsed.Fragment); err != nil {
						t.Fatal(err)
					}
					if parsed.RawQuery != "" {
						t.Fatalf("fragment response leaked a query: %s", location)
					}
				}
				if got := values.Get("error"); got != wicket.AuthorizeErrorsLoginRequired.Error() {
					t.Fatalf("error = %q, want login_required (%s)", got, location)
				}
				if got := values.Get("state"); got != "pushed-state" {
					t.Fatalf("state = %q, want pushed-state (%s)", got, location)
				}
				iss, present := values["iss"]
				if emit {
					if !present || iss[0] != s.pipeline.TestServer.URL {
						t.Fatalf("iss = %v, want %q (%s)", iss, s.pipeline.TestServer.URL, location)
					}
				} else if present {
					t.Fatalf("iss = %v emitted while the switch is off (%s)", iss, location)
				}
				if s.record(requestURI) != nil {
					t.Fatal("pushed request still stored after the error answered the client")
				}
			})
		}
	}
}
