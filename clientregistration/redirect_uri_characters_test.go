// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/gonewx/wicket/storage/models"
)

func redirectUriMetadata(t *testing.T, clientId, uri string) string {
	t.Helper()
	metadata := map[string]any{"redirect_uris": []string{uri}}
	if clientId != "" {
		metadata["client_id"] = clientId
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// TestRedirectUriCharacters: a redirect URI has to be written with the
// characters of RFC 3986, for registration and update alike.
func TestRedirectUriCharacters(t *testing.T) {
	t.Parallel()
	for _, character := range []string{" ", `"`, "<", ">", "\\", "^", "`", "{", "|", "}", "\x00", "\t", "\n", "\r", "\x1f", "\x7f"} {
		for _, uri := range []string{
			"https://app.example/cb?a=" + character + "b",
			"https://app.example/c" + character + "b",
			"com.example.app:/cb?a=" + character,
			character + "https://app.example/cb",
		} {
			f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
			requireRefused(t, f, f.register(t, redirectUriMetadata(t, "", uri)), "invalid_redirect_uri")

			f = newFixture(t, fixtureOptions{validator: permissiveValidator{}})
			c := f.registerClient(t, httpsClientMetadata)
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, uri)), "invalid_redirect_uri", before)
		}
	}
	for _, uri := range []string{
		"https://app.example/cb?a='b'",
		"https://app.example/cb?a=%7Bb%7D%20%22%3C",
		"https://app.example/cb?a=!$&()*+,;=:@/?-._~[]",
		"https://app.example/rückruf",
		"http://[::1]:8080/cb",
		"com.example.app:/cb",
	} {
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, redirectUriMetadata(t, "", uri))
		requireInformation(t, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, uri)))
		if got := f.registration(t, c.clientId).Client.RedirectUris; !slices.Equal(got, []string{uri}) {
			t.Errorf("redirect URIs = %q, want %q", got, uri)
		}
	}
}

func TestRedirectUriNeedsAHost(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"https:/app.example/cb", "https:app.example", "http:///cb"} {
		f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
		requireRefused(t, f, f.register(t, redirectUriMetadata(t, "", uri)), "invalid_redirect_uri")
	}
}

// TestEarlierRedirectUriHasToBeCorrected: a client registered before the
// characters were checked is still read, and corrected with its next update.
func TestEarlierRedirectUriHasToBeCorrected(t *testing.T) {
	t.Parallel()
	const earlier, corrected = `https://app.example/cb?a="b"`, "https://app.example/cb?a=%22b%22"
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
	requireInformation(t, f.update(t, c.clientId, bearer(c.token), redirectUriMetadata(t, c.clientId, corrected)))
}
