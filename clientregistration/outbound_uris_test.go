// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gonewx/wicket/storage/models"
)

// outboundMembers are the members whose URIs the server may connect to or
// hand out, with where a registered value is stored.
var outboundMembers = []struct {
	name   string
	stored func(*models.Client) string
}{
	{memberJwksUri, func(c *models.Client) string { return c.JwksUri }},
	{memberBackchannelLogoutUri, func(c *models.Client) string { return c.BackChannelLogoutUri }},
	{memberClientUri, func(c *models.Client) string { return c.ClientUri }},
	{memberLogoUri, func(c *models.Client) string { return c.LogoUri }},
}

// refusedOutboundUris are the values a refusing server turns down.
var refusedOutboundUris = []string{
	"http://app.example/x",
	"https://127.0.0.1/",
	"https://10.1.2.3/",
	"https://[::1]/",
	"https://169.254.169.254/",
	"https://[::ffff:10.0.0.1]/",
	"https://2130706433/",
	"https://0x7f.1/",
	"https://127.1/",
	"https://100.64.0.1/",
	"https://0.0.0.0/",
	"HTTPS://192.168.0.1./",
	"https:///x",
	"/relative",
}

// outboundMetadata is metadata the high security profile accepts, with
// member set to value. Unless member is jwks_uri the keys are inline.
func outboundMetadata(t *testing.T, member, value string) string {
	t.Helper()
	metadata := map[string]any{
		"token_endpoint_auth_method":            "private_key_jwt",
		"dpop_bound_access_tokens":              true,
		"require_pushed_authorization_requests": true,
		"redirect_uris":                         []string{"https://app.example/cb"},
		member:                                  value,
	}
	if member != memberJwksUri {
		metadata["jwks"] = json.RawMessage(`{"keys":[` + publicEcKey + `]}`)
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRegistrationRefusesPrivateNetworkUris(t *testing.T) {
	t.Parallel()
	profile := allFeatures
	profile.highSecurityProfile = true
	settings := map[string]fixtureOptions{
		"switch on":           {features: allFeatures, refusePrivateNetworkUris: true},
		"profile, switch off": {features: profile},
	}
	for setting, options := range settings {
		for _, member := range outboundMembers {
			for _, value := range refusedOutboundUris {
				t.Run(setting+": "+member.name+" "+value, func(t *testing.T) {
					t.Parallel()
					f := newFixture(t, options)
					r := f.register(t, outboundMetadata(t, member.name, value))
					requireRefused(t, f, r, "invalid_client_metadata")
					if description, _ := r.field("error_description").(string); !strings.HasPrefix(description, member.name+" ") {
						t.Fatalf("error_description = %q, want it to name %s", description, member.name)
					}
				})
			}
		}
	}
}

func TestRegistrationAcceptsPublicUris(t *testing.T) {
	t.Parallel()
	profile := allFeatures
	profile.highSecurityProfile = true
	settings := map[string]fixtureOptions{
		"switch on": {features: allFeatures, refusePrivateNetworkUris: true},
		"profile":   {features: profile},
	}
	// A name is judged where the connection is made, not at registration.
	values := []string{"https://app.example/x", "https://93.184.216.34/x", "https://[2001:db8::1]/x", "https://localhost/x"}
	for setting, options := range settings {
		for _, member := range outboundMembers {
			for _, value := range values {
				t.Run(setting+": "+member.name+" "+value, func(t *testing.T) {
					t.Parallel()
					f := newFixture(t, options)
					r := f.register(t, outboundMetadata(t, member.name, value))
					requireCreated(t, r)
					if got := member.stored(f.registration(t, r.field("client_id").(string)).Client); got != value {
						t.Fatalf("stored %s = %q, want %q", member.name, got, value)
					}
				})
			}
		}
	}
}

func TestRegistrationKeepsPrivateNetworkUrisWhileTheSwitchIsOff(t *testing.T) {
	t.Parallel()
	values := []string{"http://10.0.0.1/j", "https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/"}
	for _, member := range outboundMembers {
		for _, value := range values {
			t.Run(member.name+" "+value, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, fixtureOptions{features: allFeatures})
				r := f.register(t, outboundMetadata(t, member.name, value))
				requireCreated(t, r)
				if got := member.stored(f.registration(t, r.field("client_id").(string)).Client); got != value {
					t.Fatalf("stored %s = %q, want %q", member.name, got, value)
				}
			})
		}
	}
}

func TestUpdateRefusesPrivateNetworkUris(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{features: allFeatures, refusePrivateNetworkUris: true})
	c := f.registerClient(t, `{"redirect_uris":["https://app.example/cb"],"backchannel_logout_uri":"https://app.example/bcl"}`)

	r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","redirect_uris":["https://app.example/cb"],"backchannel_logout_uri":"https://10.0.0.1/"}`)
	if r.status != 400 || r.field("error") != "invalid_client_metadata" {
		t.Fatalf("update answered %d: %s", r.status, r.raw)
	}
	if description, _ := r.field("error_description").(string); !strings.Contains(description, memberBackchannelLogoutUri) {
		t.Fatalf("error_description = %q", description)
	}
	if f.store.updateCount() != 0 {
		t.Fatalf("the store was updated %d times", f.store.updateCount())
	}
	if got := f.registration(t, c.clientId).Client.BackChannelLogoutUri; got != "https://app.example/bcl" {
		t.Fatalf("stored backchannel_logout_uri = %q", got)
	}
}
