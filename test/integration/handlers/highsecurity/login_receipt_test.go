// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/gonewx/wicket"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// TestRequiredLoginWithoutAPermittedCredential: when the profile withholds
// the only signing credential, a request that needs a login is answered with
// a server error before the login page and stays usable.
func TestRequiredLoginWithoutAPermittedCredential(t *testing.T) {
	t.Parallel()
	r := newRotationScene(t, rotationOptions{})
	parameters := authorizationParameters(fapiClient)
	parameters.Set(wicket.AuthorizeRequestMaxAge, "0")
	pushed := r.push(r.authenticate(fapiClient, parameters))
	if pushed.status != http.StatusCreated {
		t.Fatalf("push: status %d body %v", pushed.status, pushed.body)
	}
	target := r.authorizeUrl(url.Values{
		wicket.AuthorizeRequestClientId:   {fapiClient},
		wicket.AuthorizeRequestRequestUri: {pushed.field("request_uri")},
	})

	r.first.rotateTo(r.rs256)
	for range 2 {
		if status, location := r.browse(target); status != http.StatusInternalServerError {
			t.Fatalf("authorize answered %d to %v, want 500", status, location)
		}
	}
	r.first.rotateTo(r.ps256)
	status, location := r.browse(target)
	if location == nil || location.Path != integration_common.LoginPage {
		t.Fatalf("authorize answered %d to %v, want the login page", status, location)
	}
}
