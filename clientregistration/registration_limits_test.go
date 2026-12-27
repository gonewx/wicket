// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/gonewx/wicket/storage/models"
)

const (
	publicEcKey  = `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	secretMember = "c2VjcmV0LW1lbWJlcg"
)

// compliantMetadata is metadata every assembly accepts, with the member name
// set to the JSON text value. clientId, unless empty, makes it an update body.
func compliantMetadata(clientId, name, value string) string {
	members := map[string]string{
		"token_endpoint_auth_method":            `"private_key_jwt"`,
		"jwks":                                  `{"keys":[` + publicEcKey + `]}`,
		"dpop_bound_access_tokens":              "true",
		"require_pushed_authorization_requests": "true",
		"redirect_uris":                         `["https://app.example/cb"]`,
	}
	members[name] = value
	if clientId != "" {
		members["client_id"] = `"` + clientId + `"`
	}
	texts := []string{}
	for name, value := range members {
		texts = append(texts, `"`+name+`":`+value)
	}
	return "{" + strings.Join(texts, ",") + "}"
}

// assemblies are the ways a host can tighten registration.
func assemblies() map[string]fixtureOptions {
	profile := allFeatures
	profile.highSecurityProfile = true
	return map[string]fixtureOptions{
		"default":               {features: allFeatures},
		"public addresses only": {features: allFeatures, refusePrivateNetworkUris: true},
		"high security profile": {features: profile},
	}
}

// sendMetadata sends the metadata built for the client identifier it is given
// (empty for a registration) and requires that it is refused with code, or
// accepted when code is empty. It returns the answer.
type sendMetadata func(t *testing.T, metadata func(clientId string) string, code string) result

// onRegistrationAndUpdate runs check for a registration and for an update in
// every assembly.
func onRegistrationAndUpdate(t *testing.T, change func(*fixtureOptions), check func(t *testing.T, assembly string, send sendMetadata)) {
	t.Helper()
	for assembly, options := range assemblies() {
		if change != nil {
			change(&options)
		}
		t.Run(assembly+"/registration", func(t *testing.T) {
			t.Parallel()
			check(t, assembly, func(t *testing.T, metadata func(string) string, code string) result {
				t.Helper()
				f := newFixture(t, options)
				r := f.register(t, metadata(""))
				if code == "" {
					requireCreated(t, r)
				} else {
					requireRefused(t, f, r, code)
				}
				return r
			})
		})
		t.Run(assembly+"/update", func(t *testing.T) {
			t.Parallel()
			check(t, assembly, func(t *testing.T, metadata func(string) string, code string) result {
				t.Helper()
				f := newFixture(t, options)
				c := f.registerClient(t, compliantMetadata("", "client_name", `"before"`))
				before := f.registration(t, c.clientId)
				r := f.update(t, c.clientId, bearer(c.token), metadata(c.clientId))
				if code == "" {
					requireInformation(t, r)
				} else {
					requireUpdateRefused(t, f, r, code, before)
				}
				return r
			})
		})
	}
}

func TestRegistrationKeySet(t *testing.T) {
	t.Parallel()

	secret := func(kty, member string) string {
		return fmt.Sprintf(`{"keys":[%s,{"kty":%q,"x":"a",%q:%q}]}`, publicEcKey, kty, member, secretMember)
	}
	refused := map[string]string{
		"no member keys":           `{}`,
		"no key":                   `{"keys":[]}`,
		"keys is null":             `{"keys":null}`,
		"keys is an object":        `{"keys":` + publicEcKey + `}`,
		"key is a string":          `{"keys":["` + secretMember + `"]}`,
		"key is null":              `{"keys":[null]}`,
		"no kty":                   `{"keys":[{"n":"` + secretMember + `"}]}`,
		"empty kty":                `{"keys":[{"kty":"","n":"` + secretMember + `"}]}`,
		"kty is a number":          `{"keys":[{"kty":1}]}`,
		"symmetric":                secret("oct", "k"),
		"symmetric without value":  `{"keys":[{"kty":"oct"}]}`,
		"k of another type":        secret("EC", "k"),
		"private EC":               secret("EC", "d"),
		"private OKP":              secret("OKP", "d"),
		"private AKP":              secret("AKP", "priv"),
		"private of unknown type":  secret("new", "d"),
		"private with null":        `{"keys":[{"kty":"EC","d":null}]}`,
		"private, escaped name":    `{"keys":[{"kty":"EC","\u0064":"` + secretMember + `"}]}`,
		"keys twice":               `{"keys":[{"kty":"EC","d":"` + secretMember + `"}],"keys":[` + publicEcKey + `]}`,
		"keys twice, escaped":      `{"keys":[{"kty":"EC","d":"` + secretMember + `"}],"\u006beys":[` + publicEcKey + `]}`,
		"member twice":             `{"keys":[{"kty":"oct","kty":"EC","x":"` + secretMember + `"}]}`,
		"member twice, escaped":    `{"keys":[{"kty":"oct","k\u0074y":"EC"}]}`,
		"member of an inner value": `{"keys":[{"kty":"EC","ext":[{"a":1,"a":"` + secretMember + `"}]}]}`,
	}
	for _, member := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
		refused["RSA with "+member] = secret("RSA", member)
	}
	accepted := map[string]string{
		"EC":                       `{"keys":[` + publicEcKey + `]}`,
		"several":                  `{"keys":[` + publicEcKey + `,{"kty":"RSA","n":"AQAB","e":"AQAB"}],"extra":{"keys":[]}}`,
		"OKP":                      `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`,
		"AKP":                      `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"a"}]}`,
		"unknown type":             `{"keys":[{"kty":"new"}]}`,
		"private member of no key": `{"d":"a","keys":[` + publicEcKey + `]}`,
	}
	onRegistrationAndUpdate(t, nil, func(t *testing.T, _ string, send sendMetadata) {
		for name, set := range refused {
			t.Run(name, func(t *testing.T) {
				r := send(t, func(clientId string) string { return compliantMetadata(clientId, "jwks", set) }, "invalid_client_metadata")
				description, _ := r.field("error_description").(string)
				if !strings.HasPrefix(description, "jwks") || strings.Contains(r.raw, secretMember) {
					t.Errorf("answer %s: want a description of jwks without the key", r.raw)
				}
				if strings.Contains(set, publicEcKey+",") && !strings.Contains(description, "key 2") {
					t.Errorf("description %q does not say which key", description)
				}
			})
		}
		for name, set := range accepted {
			t.Run(name, func(t *testing.T) {
				r := send(t, func(clientId string) string { return compliantMetadata(clientId, "jwks", set) }, "")
				var want any
				if err := json.Unmarshal([]byte(set), &want); err != nil {
					t.Fatal(err)
				}
				if fmt.Sprint(r.field("jwks")) != fmt.Sprint(want) {
					t.Errorf("jwks %v, want %v", r.field("jwks"), want)
				}
			})
		}
	})
}

func TestRegistrationLogoutUri(t *testing.T) {
	t.Parallel()

	withUri := func(method, uri string) func(string) string {
		return func(clientId string) string {
			encoded, err := json.Marshal(uri)
			if err != nil {
				t.Fatal(err)
			}
			metadata := compliantMetadata(clientId, "backchannel_logout_uri", string(encoded))
			return strings.Replace(metadata, `"private_key_jwt"`, `"`+method+`"`, 1)
		}
	}
	onRegistrationAndUpdate(t, nil, func(t *testing.T, assembly string, send sendMetadata) {
		for _, uri := range []string{
			"/logout", "logout", "//app.example/logout", "https:/logout", "https:///logout", "https://:443/logout", "https:app.example",
			"com.example.app:/logout", "urn:example:logout", "ldap://app.example/logout",
			"https://app.example/logout#", "https://app.example/logout#part",
			"https://user@app.example/logout", "https://@app.example/logout", "https://user:password@app.example/logout",
			"https://app.example/a b", "https://app.example/<a>", "https://app.example/\n", " https://app.example/logout", "https://app.example/%zz",
		} {
			t.Run("refused "+uri, func(t *testing.T) {
				r := send(t, withUri("private_key_jwt", uri), "invalid_client_metadata")
				if description, _ := r.field("error_description").(string); !strings.HasPrefix(description, "backchannel_logout_uri ") {
					t.Errorf("description %q", description)
				}
			})
		}
		for _, uri := range []string{"https://app.example/logout", "https://app.example:8443/logout?tenant=1", "HTTPS://app.example/logout", "https://app.example/é", ""} {
			t.Run("accepted "+uri, func(t *testing.T) { send(t, withUri("private_key_jwt", uri), "") })
		}
		// The specification lets only a confidential client use http.
		t.Run("http", func(t *testing.T) {
			code := "invalid_client_metadata"
			if assembly == "default" {
				code = ""
				send(t, withUri("client_secret_basic", "http://app.example/logout"), "")
			}
			send(t, withUri("private_key_jwt", "http://app.example/logout"), code)
		})
		if assembly == "high security profile" {
			return // It has no public clients.
		}
		t.Run("http of a public client", func(t *testing.T) {
			for _, uri := range []string{"http://app.example/logout", "HTTP://app.example/logout"} {
				send(t, withUri("none", uri), "invalid_client_metadata")
			}
		})
		t.Run("https of a public client", func(t *testing.T) { send(t, withUri("none", "https://app.example/logout"), "") })
	})
}

func manyRedirectUris(n int) string {
	uris := make([]string, n)
	for i := range uris {
		uris[i] = fmt.Sprintf("https://app.example/cb%d", i)
	}
	encoded, _ := json.Marshal(uris)
	return string(encoded)
}

func TestRegistrationRedirectUriLimit(t *testing.T) {
	t.Parallel()

	for name, limits := range map[string]struct{ option, limit int }{"default": {0, DefaultMaxRedirectUris}, "of the host": {2, 2}, "raised": {150, 150}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			onRegistrationAndUpdate(t, func(o *fixtureOptions) { o.maxRedirectUris = limits.option }, func(t *testing.T, _ string, send sendMetadata) {
				metadata := func(uris string) func(string) string {
					return func(clientId string) string { return compliantMetadata(clientId, "redirect_uris", uris) }
				}
				send(t, metadata(manyRedirectUris(limits.limit)), "")
				r := send(t, metadata(manyRedirectUris(limits.limit+1)), "invalid_redirect_uri")
				if description := r.field("error_description"); description != fmt.Sprintf("redirect_uris holds %d values, more than %d", limits.limit+1, limits.limit) {
					t.Errorf("description %q", description)
				}
				// The number is checked first.
				r = send(t, metadata(strings.Replace(manyRedirectUris(limits.limit+1), "https:", "ftp:", 1)), "invalid_redirect_uri")
				if description := fmt.Sprint(r.field("error_description")); !strings.Contains(description, "more than") {
					t.Errorf("description %q", description)
				}
			})
		})
	}
	if DefaultMaxRedirectUris != 100 {
		t.Errorf("default limit %d", DefaultMaxRedirectUris)
	}
}

// What was registered before the rules is served as it is. Only an update has
// to meet them, also one that sends back what a read returned.
func TestRulesApplyToRegisteredClientsOnUpdateOnly(t *testing.T) {
	t.Parallel()

	var uris []string
	if err := json.Unmarshal([]byte(manyRedirectUris(101)), &uris); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*models.Client)
		code   string
	}{
		"private key":            {func(c *models.Client) { c.Jwks = `{"keys":[{"kty":"EC","d":"a"}]}` }, "invalid_client_metadata"},
		"no key":                 {func(c *models.Client) { c.Jwks = `{"keys":[]}` }, "invalid_client_metadata"},
		"relative logout URI":    {func(c *models.Client) { c.BackChannelLogoutUri = "/logout" }, "invalid_client_metadata"},
		"too many redirect URIs": {func(c *models.Client) { c.RedirectUris = uris }, "invalid_redirect_uri"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: allFeatures})
			c := f.registerClient(t, compliantMetadata("", "client_name", `"old"`))
			f.setRegistration(t, func(r *models.ClientRegistration) { tc.change(r.Client) })

			read := f.read(t, c.clientId, bearer(c.token))
			requireInformation(t, read)
			back := map[string]any{}
			for name, value := range read.body {
				if !strings.HasPrefix(name, "registration_") && name != "client_id_issued_at" {
					back[name] = value
				}
			}
			body, err := json.Marshal(back)
			if err != nil {
				t.Fatal(err)
			}
			before := f.registration(t, c.clientId)
			requireUpdateRefused(t, f, f.update(t, c.clientId, bearer(c.token), string(body)), tc.code, before)
			requireInformation(t, f.update(t, c.clientId, bearer(c.token), compliantMetadata(c.clientId, "client_name", `"new"`)))
		})
	}
}
