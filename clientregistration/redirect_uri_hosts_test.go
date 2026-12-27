// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/storage/models"
)

// profileMetadata is metadata that complies with the high security profile,
// with the redirect URI uri; clientId, unless empty, makes it an update body.
func profileMetadata(t *testing.T, clientId, uri string) string {
	t.Helper()
	metadata := map[string]any{
		"token_endpoint_auth_method":            "private_key_jwt",
		"jwks":                                  json.RawMessage(`{"keys":[` + publicEcKey + `]}`),
		"dpop_bound_access_tokens":              true,
		"require_pushed_authorization_requests": true,
		"redirect_uris":                         []string{uri},
	}
	if clientId != "" {
		metadata["client_id"] = clientId
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// unusableRedirectUris are refused whether or not the high security profile
// is enabled.
var unusableRedirectUris = []string{
	// No host.
	"https:///cb",
	"https:cb",
	"https:/cb",
	"https://:443/cb",
	"http:///cb",
	// User information, also when it is empty.
	"https://user@app.example/cb",
	"https://user:password@app.example/cb",
	"https://@app.example/cb",
	"https://:@app.example/cb",
	"HTTPS://user@app.example/cb",
	"http://user@127.0.0.1/cb",
	"http://@[::1]/cb",
	"http://127.0.0.1:80@app.example/cb",
	// http beyond the loopback interface.
	"http://app.example/cb",
	"HTTP://app.example/cb",
	"http://192.0.2.1/cb",
	"http://10.0.0.1/cb",
	"http://0.0.0.0/cb",
	"http://127.0.0.2/cb",
	"http://127.1/cb",
	"http://127.0.0.1./cb",
	"http://127.0.0.1.app.example/cb",
	"http://localhost./cb",
	"http://app.localhost/cb",
	"http://localhost.app.example/cb",
	// A letter that differs from s only without regard to case.
	"http://localho%C5%BFt/cb",
	"http://[0:0:0:0:0:0:0:1]/cb",
	"http://[::01]/cb",
	"http://[::ffff:127.0.0.1]/cb",
	"http://[::1%25lo]/cb",
	"http://[::2]/cb",
}

func TestRegistrationRefusesUnusableRedirectUris(t *testing.T) {
	t.Parallel()
	for _, uri := range unusableRedirectUris {
		t.Run(uri, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
			requireRefused(t, f, f.register(t, redirectUriMetadata(t, "", uri)), "invalid_redirect_uri")
		})
		t.Run("update to "+uri, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
			c := f.registerClient(t, httpsClientMetadata)
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, uri)), "invalid_redirect_uri", before)
		})
	}
	t.Run("one of several", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
		requireRefused(t, f, f.register(t, `{"redirect_uris":["https://app.example/cb","http://127.0.0.1/cb","http://app.example/cb"]}`), "invalid_redirect_uri")
	})
}

func TestRegistrationKeepsAcceptedRedirectUris(t *testing.T) {
	t.Parallel()
	loopback := []string{
		"http://127.0.0.1/cb",
		"http://127.0.0.1:8080/cb",
		"http://127.0.0.1",
		"http://[::1]/cb",
		"http://[::1]:8080/cb?a=b",
	}
	localhost := []string{"http://localhost/cb", "http://localhost:8080/cb", "http://LocalHost/cb"}
	others := []string{
		"https://app.example/cb",
		"https://app.example/@user",
		"https://app.example/cb?a=b@c",
		"https://192.0.2.1/cb",
		"https://127.0.0.2/cb",
		"https://[2001:db8::1]:8443/cb",
		"https://localhost/cb",
		"com.example.app:/cb",
		"com.example.app:/cb?a=b@c",
		"myapp://cb",
		"myapp://user@cb",
		"urn:ietf:wg:oauth:2.0:oob",
	}
	accept := func(t *testing.T, features features, uri string, metadata func(*testing.T, string, string) string) {
		t.Helper()
		f := newFixture(t, fixtureOptions{features: features})
		c := f.registerClient(t, metadata(t, "", uri))
		requireInformation(t, f.update(t, c.clientId, bearer(c.token), metadata(t, c.clientId, uri)))
		if got := f.registration(t, c.clientId).Client.RedirectUris; !slices.Equal(got, []string{uri}) {
			t.Errorf("redirect URIs = %q, want %q", got, uri)
		}
	}
	for _, uri := range slices.Concat(loopback, localhost, others) {
		accept(t, allFeatures, uri, redirectUriMetadata)
	}
	profile := allFeatures
	profile.highSecurityProfile = true
	for _, uri := range slices.Concat(loopback, others) {
		accept(t, profile, uri, profileMetadata)
	}
}

// TestRegistrationUnderTheHighSecurityProfileRefusesHttpRedirects: the answer
// names the redirect URI, also where the profile check would refuse it too.
func TestRegistrationUnderTheHighSecurityProfileRefusesHttpRedirects(t *testing.T) {
	t.Parallel()
	profile := allFeatures
	profile.highSecurityProfile = true
	for _, uri := range append([]string{"http://localhost/cb", "http://localhost:8080/cb", "http://LOCALHOST/cb"}, unusableRedirectUris...) {
		for name, options := range map[string]fixtureOptions{
			"shared validator":   {features: profile},
			"replaced validator": {features: profile, validator: permissiveValidator{}},
		} {
			t.Run(uri+"/"+name, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, options)
				requireRefused(t, f, f.register(t, profileMetadata(t, "", uri)), "invalid_redirect_uri")
			})
			t.Run("update to "+uri+"/"+name, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, options)
				c := f.registerClient(t, profileMetadata(t, "", "https://app.example/cb"))
				before := f.registration(t, c.clientId)
				requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), profileMetadata(t, c.clientId, uri)), "invalid_redirect_uri", before)
			})
		}
	}
}

// TestRegistrationNamesTheHttpHosts: the description tells the developer
// which hosts http is accepted with.
func TestRegistrationNamesTheHttpHosts(t *testing.T) {
	t.Parallel()
	for _, highSecurityProfile := range []bool{false, true} {
		features := allFeatures
		features.highSecurityProfile = highSecurityProfile
		f := newFixture(t, fixtureOptions{features: features})
		description, _ := f.register(t, profileMetadata(t, "", "http://app.example/cb")).field("error_description").(string)
		if !strings.Contains(description, "127.0.0.1") || !strings.Contains(description, "[::1]") ||
			strings.Contains(description, "localhost") == highSecurityProfile {
			t.Errorf("profile %v: error_description = %q", highSecurityProfile, description)
		}
	}
}

func TestRegistrationRefusesVbscriptWithAReplacedPrefixTable(t *testing.T) {
	t.Parallel()
	for _, prefixes := range [][]string{nil, {}, {""}, {"com.example."}} {
		options := fixtureOptions{validation: &config_options.ValidationOptions{InvalidRedirectUriPrefixes: prefixes}, validator: permissiveValidator{}}
		for _, value := range []string{"vbscript:msgbox(1)", "VBScript:msgbox(1)"} {
			f := newFixture(t, options)
			requireRefused(t, f, f.register(t, redirectUriMetadata(t, "", value)), "invalid_redirect_uri")
			f = newFixture(t, options)
			c := f.registerClient(t, httpsClientMetadata)
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, value)), "invalid_redirect_uri", before)

			for _, member := range displayedUriMembers {
				f := newFixture(t, options)
				r := f.register(t, memberMetadata(t, "", member.name, value))
				requireMemberRefused(t, r, member.name)
				requireRefused(t, f, r, "invalid_client_metadata")

				f = newFixture(t, options)
				c := f.registerClient(t, httpsClientMetadata)
				before := f.registration(t, c.clientId)
				u := f.update(t, c.clientId, bearer(c.token), memberMetadata(t, c.clientId, member.name, value))
				requireMemberRefused(t, u, member.name)
				requireUpdateRefused(t, f, u, "invalid_client_metadata", before)
			}
		}
	}
}

// TestEarlierHttpRedirectUriHasToBeReplaced: a client registered before the
// host was checked is still read, and replaces the address with its next
// update.
func TestEarlierHttpRedirectUriHasToBeReplaced(t *testing.T) {
	t.Parallel()
	for _, earlier := range []string{"http://app.example/cb", "https://user@app.example/cb"} {
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, httpsClientMetadata)
		f.setRegistration(t, func(registration *models.ClientRegistration) {
			registration.Client.RedirectUris = []string{earlier}
		})
		r := f.read(t, c.clientId, bearer(c.token))
		requireInformation(t, r)
		if got := stringsOf(t, r.field("redirect_uris")); !slices.Equal(got, []string{earlier}) {
			t.Fatalf("redirect_uris = %q", got)
		}
		before := f.registration(t, c.clientId)
		requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, earlier)), "invalid_redirect_uri", before)
		requireInformation(t, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, "https://app.example/cb")))
	}
}
