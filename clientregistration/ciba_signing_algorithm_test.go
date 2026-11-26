// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"strings"
	"testing"

	validators_impl "github.com/gonewx/wicket/validators/impl"
)

const (
	cibaSigningNotEnabled  = "client declares a backchannel authentication request signing algorithm but signed backchannel authentication requests are not enabled"
	cibaSigningNotAccepted = "client declares a backchannel authentication request signing algorithm the server does not accept"
)

// cibaSigningFeatures declares signed backchannel authentication requests
// with algorithms, nil while they are not enabled.
type cibaSigningFeatures struct {
	features
	algorithms []string
}

func (f cibaSigningFeatures) BackchannelAuthenticationRequestSigningAlgorithms() []string {
	return f.algorithms
}

// newCIBASigningFixture is a fixture whose client configuration validator
// is the runtime one over declarations accepting algorithms.
func newCIBASigningFixture(t *testing.T, algorithms []string) *fixture {
	t.Helper()
	return newFixture(t, fixtureOptions{
		validator: validators_impl.NewClientConfigurationValidator(cibaSigningFeatures{algorithms: algorithms}),
	})
}

func cibaSigningBody(clientId, value string) string {
	body := `{"grant_types":["client_credentials"],"client_name":"A"`
	if clientId != "" {
		body = `{"client_id":"` + clientId + `",` + strings.TrimPrefix(body, "{")
	}
	if value != "" {
		body += `,"backchannel_authentication_request_signing_alg":` + value
	}
	return body + "}"
}

func TestRegistrationStoresTheBackchannelRequestSigningAlgorithm(t *testing.T) {
	t.Parallel()
	f := newCIBASigningFixture(t, validators_impl.AsymmetricRequestObjectSigningAlgorithms())
	r := f.register(t, cibaSigningBody("", `"PS256"`))
	requireCreated(t, r)
	if r.field(memberBackchannelAuthRequestSigningAlg) != "PS256" {
		t.Fatalf("response = %s; want the algorithm answered", r.raw)
	}
	clientId := r.field("client_id").(string)
	if got := f.registration(t, clientId).Client.BackchannelAuthenticationRequestSigningAlgorithm; got != "PS256" {
		t.Fatalf("stored algorithm = %q, want PS256", got)
	}
	read := f.read(t, clientId, bearer(r.field("registration_access_token").(string)))
	requireInformation(t, read)
	if read.field(memberBackchannelAuthRequestSigningAlg) != "PS256" {
		t.Fatalf("read = %s; want the algorithm answered", read.raw)
	}
}

func TestRegistrationWithoutBackchannelRequestSigningAlgorithmOmitsIt(t *testing.T) {
	t.Parallel()
	f := newCIBASigningFixture(t, nil)
	r := f.register(t, cibaSigningBody("", ""))
	requireCreated(t, r)
	if _, ok := r.body[memberBackchannelAuthRequestSigningAlg]; ok {
		t.Fatalf("response = %s; want the member omitted", r.raw)
	}
	read := f.read(t, r.field("client_id").(string), bearer(r.field("registration_access_token").(string)))
	requireInformation(t, read)
	if _, ok := read.body[memberBackchannelAuthRequestSigningAlg]; ok {
		t.Fatalf("read = %s; want the member omitted", read.raw)
	}
}

// cibaSigningRefusals are the refused values of the member, with the
// algorithms the server accepts and the description of the refusal.
var cibaSigningRefusals = map[string]struct {
	algorithms  []string
	value       string
	description string
}{
	"not enabled":           {nil, `"ES256"`, cibaSigningNotEnabled},
	"symmetric":             {validators_impl.AsymmetricRequestObjectSigningAlgorithms(), `"HS256"`, cibaSigningNotAccepted},
	"none":                  {validators_impl.AsymmetricRequestObjectSigningAlgorithms(), `"none"`, cibaSigningNotAccepted},
	"outside the profile":   {validators_impl.HighSecurityProfileSigningAlgorithms(), `"RS256"`, cibaSigningNotAccepted},
	"not a string":          {validators_impl.AsymmetricRequestObjectSigningAlgorithms(), `256`, memberBackchannelAuthRequestSigningAlg + " is not a string"},
	"array of an algorithm": {validators_impl.AsymmetricRequestObjectSigningAlgorithms(), `["ES256"]`, memberBackchannelAuthRequestSigningAlg + " is not a string"},
}

func TestRegistrationRefusesBackchannelRequestSigningAlgorithms(t *testing.T) {
	t.Parallel()
	for name, tc := range cibaSigningRefusals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newCIBASigningFixture(t, tc.algorithms)
			r := f.register(t, cibaSigningBody("", tc.value))
			requireRefused(t, f, r, "invalid_client_metadata")
			if r.field("error_description") != tc.description {
				t.Fatalf("error_description = %v, want %q", r.field("error_description"), tc.description)
			}
		})
	}
}

func TestUpdateStoresTheBackchannelRequestSigningAlgorithm(t *testing.T) {
	t.Parallel()
	f := newCIBASigningFixture(t, validators_impl.AsymmetricRequestObjectSigningAlgorithms())
	c := f.registerClient(t, cibaSigningBody("", ""))
	r := f.update(t, c.clientId, bearer(c.token), cibaSigningBody(c.clientId, `"ES384"`))
	requireInformation(t, r)
	if r.field(memberBackchannelAuthRequestSigningAlg) != "ES384" {
		t.Fatalf("response = %s; want the algorithm answered", r.raw)
	}
	client, err := f.store.FindClientById(context.Background(), c.clientId)
	if err != nil {
		t.Fatal(err)
	}
	if client.BackchannelAuthenticationRequestSigningAlgorithm != "ES384" {
		t.Fatalf("stored algorithm = %q, want ES384", client.BackchannelAuthenticationRequestSigningAlgorithm)
	}
	read := f.read(t, c.clientId, bearer(c.token))
	requireInformation(t, read)
	if read.field(memberBackchannelAuthRequestSigningAlg) != "ES384" {
		t.Fatalf("read = %s; want the algorithm answered", read.raw)
	}
	// An update that leaves the member out clears it.
	requireInformation(t, f.update(t, c.clientId, bearer(c.token), cibaSigningBody(c.clientId, "")))
	if got := f.registration(t, c.clientId).Client.BackchannelAuthenticationRequestSigningAlgorithm; got != "" {
		t.Fatalf("stored algorithm = %q after an update without it", got)
	}
}

func TestUpdateRefusesBackchannelRequestSigningAlgorithms(t *testing.T) {
	t.Parallel()
	for name, tc := range cibaSigningRefusals {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newCIBASigningFixture(t, tc.algorithms)
			c := f.registerClient(t, cibaSigningBody("", ""))
			before := f.registration(t, c.clientId)
			r := f.update(t, c.clientId, bearer(c.token), cibaSigningBody(c.clientId, tc.value))
			if r.status != 400 || r.field("error") != "invalid_client_metadata" || r.field("error_description") != tc.description {
				t.Fatalf("status %d error %v description %v; want 400 invalid_client_metadata %q", r.status, r.field("error"), r.field("error_description"), tc.description)
			}
			requireUnchanged(t, f, before)
		})
	}
}
