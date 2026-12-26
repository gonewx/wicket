// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

type unreachable struct{ calls atomic.Int64 }

func (u *unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	u.calls.Add(1)
	return nil, errors.New("unexpected request")
}

// TestHighSecurityProfileNeverFetchesRequestObjects checks that the profile,
// which requires pushed requests, refuses an https request_uri unread.
func TestHighSecurityProfileNeverFetchesRequestObjects(t *testing.T) {
	t.Parallel()
	transport := &unreachable{}
	s := newScene(t, sceneOptions{configure: func(p *integration_common.WicketPipeline) {
		godi.GetRequired[*config_options.WicketOptions](p.Root).Endpoints.EnableJwtRequestUri = true
		p.Root.ServerConfig().SetJwtRequestUriHttpClient(&http.Client{Transport: transport})
	}})
	s.login()
	_, location := s.browse(s.authorizeUrl(url.Values{
		wicket.AuthorizeRequestClientId:     {fapiClient},
		wicket.AuthorizeRequestResponseType: {"code"},
		wicket.AuthorizeRequestRequestUri:   {"https://rp.example/request.jwt"},
	}))
	s.pipeline.ErrorMessage = nil
	s.browse(location.String())
	if m := s.pipeline.ErrorMessage; m == nil || m.Error != wicket.AuthorizeErrorsInvalidRequest.Error() {
		t.Fatalf("error page shows %+v", m)
	}
	if n := transport.calls.Load(); n != 0 {
		t.Fatalf("%d fetches", n)
	}
	if s.authorizationCode() == "" {
		t.Fatal("pushed request got no code")
	}
}
