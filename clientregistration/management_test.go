// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// registeredCredentials are the values a registration answered.
type registeredCredentials struct {
	clientId string
	secret   string
	token    string
}

func (f *fixture) registerClient(t *testing.T, body string) registeredCredentials {
	t.Helper()
	r := f.register(t, body)
	requireCreated(t, r)
	secret, _ := r.field("client_secret").(string)
	return registeredCredentials{
		clientId: r.field("client_id").(string),
		secret:   secret,
		token:    r.field("registration_access_token").(string),
	}
}

func bearer(token string) http.Header {
	return http.Header{"Authorization": {"Bearer " + token}}
}

func (f *fixture) read(t *testing.T, clientId string, header http.Header) result {
	t.Helper()
	return f.sendTo(t, http.MethodGet, clientId, "", "", header)
}

func (f *fixture) update(t *testing.T, clientId string, header http.Header, body string) result {
	t.Helper()
	return f.sendTo(t, http.MethodPut, clientId, "application/json", body, header)
}

// setRegistration writes a registration past the update count and hook.
func (f *fixture) setRegistration(t *testing.T, change func(*models.ClientRegistration)) {
	t.Helper()
	registration := f.store.MemoryClientRegistrationStore
	for _, clientId := range f.store.ids {
		stored, err := registration.FindClientRegistration(context.Background(), clientId)
		if err != nil {
			continue
		}
		change(stored)
		if _, err := registration.UpdateClientRegistration(context.Background(), stored, stored.Revision); err != nil {
			t.Fatalf("UpdateClientRegistration: %v", err)
		}
	}
}

// conflicts makes the first n updates conflict, every update when n < 0.
func conflicts(n int) func(int) error {
	return func(update int) error {
		if n < 0 || update <= n {
			return fmt.Errorf("injected: %w", storage.ErrVersionConflict)
		}
		return nil
	}
}

func requireInformation(t *testing.T, r result) {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", r.status, r.raw)
	}
	for name, want := range map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store", "Pragma": "no-cache"} {
		if got := r.header.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}

func requireUnauthorized(t *testing.T, r result, challenge string) {
	t.Helper()
	if r.status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: %s", r.status, r.raw)
	}
	if got := r.header.Get("WWW-Authenticate"); got != challenge {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, challenge)
	}
	if strings.Contains(r.raw, "client_secret") {
		t.Fatalf("the refusal carries a secret: %s", r.raw)
	}
}

func requireServerError(t *testing.T, f *fixture, r result) {
	t.Helper()
	if r.status != http.StatusInternalServerError || r.raw != serverErrorBody {
		t.Fatalf("status = %d, body %q, want 500", r.status, r.raw)
	}
	if !strings.Contains(f.logs.String(), "level=ERROR") {
		t.Fatalf("the failure was not logged: %s", f.logs.String())
	}
}

// requireUnchanged fails when the registration of clientId differs from
// before.
func requireUnchanged(t *testing.T, f *fixture, before *models.ClientRegistration) {
	t.Helper()
	after := f.registration(t, before.Client.ClientId)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the registration changed:\n%+v\n%+v", before, after)
	}
}

// requireLogsHold fails when the logs show any of values.
func requireLogsHold(t *testing.T, f *fixture, values ...string) {
	t.Helper()
	logs := f.logs.String()
	for _, value := range values {
		if value != "" && strings.Contains(logs, value) {
			t.Fatalf("the logs show a credential: %s", logs)
		}
	}
}

const secretClientMetadata = `{"grant_types":["client_credentials"],"client_name":"A"}`

func TestReadRotatesTheSecretOfASecretClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})
	c := f.registerClient(t, secretClientMetadata)

	r := f.read(t, c.clientId, bearer(c.token))
	requireInformation(t, r)
	secret, _ := r.field("client_secret").(string)
	if len(secret) != 43 || secret == c.secret {
		t.Fatalf("client_secret = %q, want a new secret", secret)
	}
	if r.field("client_secret_expires_at") != float64(0) {
		t.Fatalf("client_secret_expires_at = %v", r.field("client_secret_expires_at"))
	}
	if r.field("registration_access_token") != c.token {
		t.Fatal("the registration access token is not the one presented")
	}
	if r.field("client_id_issued_at") != float64(testNow.Unix()) {
		t.Fatalf("client_id_issued_at = %v", r.field("client_id_issued_at"))
	}
	if r.field("registration_client_uri") != testBaseUrl+"/connect/register?client_id="+url.QueryEscape(c.clientId) {
		t.Fatalf("registration_client_uri = %v", r.field("registration_client_uri"))
	}

	registration := f.registration(t, c.clientId)
	if registration.Revision != 2 {
		t.Fatalf("Revision = %d, want 2", registration.Revision)
	}
	secrets := registration.Client.ClientSecrets
	if len(secrets) != 1 || secrets[0].Value != utils.Sha256(secret) || secrets[0].Type != wicket.SecretTypesSharedSecret || !secrets[0].Expiration.IsZero() {
		t.Fatalf("stored secrets = %+v, want the new secret alone", secrets)
	}
	if registration.RegistrationAccessTokenDigest != RegistrationAccessTokenDigest(c.token) || !registration.RegistrationTime.Equal(testNow) {
		t.Fatal("the registration access token digest or the registration time changed")
	}
	for name, value := range clientMetadata(registration.Client) {
		if !reflect.DeepEqual(fmt.Sprint(r.field(name)), fmt.Sprint(value)) {
			t.Fatalf("%s = %v in the response, %v stored", name, r.field(name), value)
		}
	}

	again := f.read(t, c.clientId, bearer(c.token))
	requireInformation(t, again)
	if again.field("client_secret") == secret {
		t.Fatal("a second read answered the same secret")
	}
	requireLogsHold(t, f, c.token, c.secret, secret)
}

// TestReadRotationKeepsTheHostSettings pins that while a read rotates the
// secret, RequireConsent, AllowedCorsOrigins and Enabled keep their stored
// values, whether they are the registration defaults or values the host set.
func TestReadRotationKeepsTheHostSettings(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		publicClientCors bool
		hostSettings     bool
	}{
		// A secret client never gets derived CORS origins, so with the
		// switch on only the host settings row can detect a re-derivation;
		// the defaults row checks that turning the switch on derives
		// nothing for a secret client on read.
		"defaults":                              {},
		"defaults with public client CORS":      {publicClientCors: true},
		"host settings":                         {hostSettings: true},
		"host settings with public client CORS": {publicClientCors: true, hostSettings: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{publicClientCors: tt.publicClientCors})
			c := f.registerClient(t, secretClientMetadata)
			if tt.hostSettings {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					registration.Client.RequireConsent = false
					registration.Client.AllowedCorsOrigins = []string{"https://host.example"}
					registration.Client.Enabled = false
				})
			}
			before := f.registration(t, c.clientId)

			r := f.read(t, c.clientId, bearer(c.token))
			requireInformation(t, r)
			secret, _ := r.field("client_secret").(string)
			if secret == "" || secret == c.secret {
				t.Fatalf("client_secret = %q, want a new secret", secret)
			}

			after := f.registration(t, c.clientId)
			if after.Revision != before.Revision+1 {
				t.Fatalf("Revision = %d, want %d", after.Revision, before.Revision+1)
			}
			if after.Client.RequireConsent != before.Client.RequireConsent {
				t.Fatalf("RequireConsent = %v, want %v", after.Client.RequireConsent, before.Client.RequireConsent)
			}
			if !slices.Equal(after.Client.AllowedCorsOrigins, before.Client.AllowedCorsOrigins) {
				t.Fatalf("AllowedCorsOrigins = %v, want %v", after.Client.AllowedCorsOrigins, before.Client.AllowedCorsOrigins)
			}
			if after.Client.Enabled != before.Client.Enabled {
				t.Fatalf("Enabled = %v, want %v", after.Client.Enabled, before.Client.Enabled)
			}
		})
	}
}

func TestReadOfAClientWithoutSecret(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"public":          `{"token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]}`,
		"private_key_jwt": `{"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]},"grant_types":["client_credentials"]}`,
		"tls_client_auth": `{"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"CN=app","grant_types":["client_credentials"]}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: allFeatures})
			c := f.registerClient(t, body)
			before := f.registration(t, c.clientId)

			r := f.read(t, c.clientId, bearer(c.token))
			requireInformation(t, r)
			if _, ok := r.body["client_secret"]; ok {
				t.Fatalf("a secret was answered: %s", r.raw)
			}
			if _, ok := r.body["client_secret_expires_at"]; ok {
				t.Fatalf("client_secret_expires_at was answered: %s", r.raw)
			}
			if r.field("token_endpoint_auth_method") != name && !(name == "public" && r.field("token_endpoint_auth_method") == "none") {
				t.Fatalf("token_endpoint_auth_method = %v", r.field("token_endpoint_auth_method"))
			}
			if r.field("registration_access_token") != c.token {
				t.Fatal("the registration access token is not the one presented")
			}
			if f.store.updateCount() != 0 {
				t.Fatalf("the store was updated %d times", f.store.updateCount())
			}
			requireUnchanged(t, f, before)
		})
	}
}

func TestReadRetriesRevisionConflicts(t *testing.T) {
	t.Parallel()

	t.Run("one conflict", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onUpdate = conflicts(1)

		r := f.read(t, c.clientId, bearer(c.token))
		requireInformation(t, r)
		if f.store.updateCount() != 2 {
			t.Fatalf("updates = %d, want 2", f.store.updateCount())
		}
		registration := f.registration(t, c.clientId)
		if registration.Revision != 2 || registration.Client.ClientSecrets[0].Value != utils.Sha256(r.field("client_secret").(string)) {
			t.Fatal("the answered secret is not the committed one")
		}
	})
	t.Run("a concurrent write", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		var concurrent string
		f.store.onUpdate = func(update int) error {
			if update == 1 {
				// Another read commits its secret first.
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					var err error
					concurrent, err = issueSecret(registration.Client)
					if err != nil {
						t.Fatal(err)
					}
				})
			}
			return nil
		}

		r := f.read(t, c.clientId, bearer(c.token))
		requireInformation(t, r)
		secret := r.field("client_secret").(string)
		registration := f.registration(t, c.clientId)
		if secret == concurrent || registration.Revision != 3 || registration.Client.ClientSecrets[0].Value != utils.Sha256(secret) {
			t.Fatal("the answered secret is not the committed one")
		}
	})
	t.Run("a concurrent change to a client without secret", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onUpdate = func(update int) error {
			if update == 1 {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					registration.Client.RequireClientSecret = false
					registration.Client.ClientSecrets = nil
				})
			}
			return nil
		}

		r := f.read(t, c.clientId, bearer(c.token))
		requireInformation(t, r)
		if _, ok := r.body["client_secret"]; ok || r.field("token_endpoint_auth_method") != "none" {
			t.Fatalf("the reloaded client was not classified again: %s", r.raw)
		}
		if f.store.updateCount() != 1 {
			t.Fatalf("updates = %d, want 1", f.store.updateCount())
		}
	})
	t.Run("a concurrent change of the registration access token", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onUpdate = func(update int) error {
			if update == 1 {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					registration.RegistrationAccessTokenDigest = RegistrationAccessTokenDigest("other")
				})
			}
			return nil
		}

		requireUnauthorized(t, f.read(t, c.clientId, bearer(c.token)), `Bearer error="invalid_token"`)
		if f.store.updateCount() != 1 {
			t.Fatalf("updates = %d, want 1", f.store.updateCount())
		}
	})
	t.Run("conflicts exhaust the attempts", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		before := f.registration(t, c.clientId)
		f.store.onUpdate = conflicts(-1)

		r := f.read(t, c.clientId, bearer(c.token))
		requireServerError(t, f, r)
		if f.store.updateCount() != managementAttempts {
			t.Fatalf("updates = %d, want %d", f.store.updateCount(), managementAttempts)
		}
		requireUnchanged(t, f, before)
		requireLogsHold(t, f, c.token, c.secret, before.RegistrationAccessTokenDigest)
		if !strings.Contains(f.logs.String(), c.clientId) {
			t.Fatalf("the client was not named in the log: %s", f.logs.String())
		}
	})
	t.Run("another write failure", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		before := f.registration(t, c.clientId)
		f.store.onUpdate = func(int) error { return errors.New("injected failure") }

		requireServerError(t, f, f.read(t, c.clientId, bearer(c.token)))
		if f.store.updateCount() != 1 {
			t.Fatalf("updates = %d, want 1", f.store.updateCount())
		}
		requireUnchanged(t, f, before)
	})
}

// A registration removed between the read and the write is a client that
// does not exist.
func TestManagementOfAClientRemovedBeforeTheWrite(t *testing.T) {
	t.Parallel()
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{})
			c := f.registerClient(t, secretClientMetadata)
			f.store.onUpdate = func(int) error { return fmt.Errorf("injected: %w", storage.ErrNotFound) }

			var r result
			if method == http.MethodGet {
				r = f.read(t, c.clientId, bearer(c.token))
			} else {
				r = f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]}`)
			}
			requireUnauthorized(t, r, `Bearer error="invalid_token"`)
			if f.store.updateCount() != 1 {
				t.Fatalf("updates = %d, want 1", f.store.updateCount())
			}
		})
	}
}

// A conflicting write reloads the registration and authenticates the
// request against it again.
func TestManagementAuthenticatesTheReloadedRegistration(t *testing.T) {
	t.Parallel()
	changes := map[string]func(t *testing.T, f *fixture, clientId string){
		"token changed": func(t *testing.T, f *fixture, _ string) {
			f.setRegistration(t, func(registration *models.ClientRegistration) {
				registration.RegistrationAccessTokenDigest = RegistrationAccessTokenDigest("other")
			})
		},
		"digest cleared": func(t *testing.T, f *fixture, _ string) {
			f.setRegistration(t, func(registration *models.ClientRegistration) {
				registration.RegistrationAccessTokenDigest = ""
			})
		},
		"registration removed": func(t *testing.T, f *fixture, clientId string) {
			if err := f.store.MemoryClientRegistrationStore.RemoveClientRegistration(context.Background(), clientId, 1); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range changes {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			t.Run(method+" "+name, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, fixtureOptions{})
				c := f.registerClient(t, secretClientMetadata)
				f.store.onUpdate = func(update int) error {
					change(t, f, c.clientId)
					return fmt.Errorf("injected: %w", storage.ErrVersionConflict)
				}

				var r result
				if method == http.MethodGet {
					r = f.read(t, c.clientId, bearer(c.token))
				} else {
					r = f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"],"client_name":"B"}`)
				}
				requireUnauthorized(t, r, `Bearer error="invalid_token"`)
				if f.store.updateCount() != 1 {
					t.Fatalf("updates = %d, want 1", f.store.updateCount())
				}
			})
		}
	}
}

func TestManagementAuthentication(t *testing.T) {
	t.Parallel()
	const invalidToken = `Bearer error="invalid_token"`

	tests := map[string]struct {
		clientId  func(c registeredCredentials) string
		header    func(t *testing.T, f *fixture, c registeredCredentials) http.Header
		prepare   func(t *testing.T, f *fixture)
		challenge string
	}{
		"no authorization": {
			header:    func(*testing.T, *fixture, registeredCredentials) http.Header { return nil },
			challenge: "Bearer",
		},
		"empty bearer token": {
			header: func(*testing.T, *fixture, registeredCredentials) http.Header {
				return http.Header{"Authorization": {"Bearer "}}
			},
			challenge: "Bearer",
		},
		"another scheme": {
			header: func(_ *testing.T, _ *fixture, c registeredCredentials) http.Header {
				return http.Header{"Authorization": {"Basic " + c.token}}
			},
			challenge: "Bearer",
		},
		"wrong token": {
			header:    func(*testing.T, *fixture, registeredCredentials) http.Header { return bearer("wrong") },
			challenge: invalidToken,
		},
		"the token digest": {
			header: func(_ *testing.T, _ *fixture, c registeredCredentials) http.Header {
				return bearer(RegistrationAccessTokenDigest(c.token))
			},
			challenge: invalidToken,
		},
		"another client's token": {
			header: func(t *testing.T, f *fixture, _ registeredCredentials) http.Header {
				return bearer(f.registerClient(t, secretClientMetadata).token)
			},
			challenge: invalidToken,
		},
		"no stored digest": {
			prepare: func(t *testing.T, f *fixture) {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					registration.RegistrationAccessTokenDigest = ""
				})
			},
			challenge: invalidToken,
		},
		"unknown client": {
			clientId:  func(registeredCredentials) string { return "unknown" },
			challenge: invalidToken,
		},
	}
	for name, tc := range tests {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			t.Run(method+" "+name, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, fixtureOptions{})
				c := f.registerClient(t, secretClientMetadata)
				header := bearer(c.token)
				if tc.header != nil {
					header = tc.header(t, f, c)
				}
				if tc.prepare != nil {
					tc.prepare(t, f)
				}
				clientId := c.clientId
				if tc.clientId != nil {
					clientId = tc.clientId(c)
				}
				before := f.registration(t, c.clientId)

				var r result
				if method == http.MethodGet {
					r = f.read(t, clientId, header)
				} else {
					r = f.update(t, clientId, header, `{"client_id":"`+clientId+`","grant_types":["client_credentials"],"client_name":"B"}`)
				}
				requireUnauthorized(t, r, tc.challenge)
				if f.store.updateCount() != 0 {
					t.Fatalf("the store was updated %d times", f.store.updateCount())
				}
				requireUnchanged(t, f, before)
			})
		}
	}

	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method+" a failing store read", func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{})
			c := f.registerClient(t, secretClientMetadata)
			f.store.findFailure = errors.New("injected failure")
			var r result
			if method == http.MethodGet {
				r = f.read(t, c.clientId, bearer(c.token))
			} else {
				r = f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`"}`)
			}
			requireServerError(t, f, r)
			requireLogsHold(t, f, c.token, RegistrationAccessTokenDigest(c.token))
		})
	}

	// The admission policy guards registration only.
	t.Run("the admission policy does not apply", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{admission: RequireInitialAccessToken(func(_ context.Context, token string) (bool, error) {
			return token == "initial", nil
		})})
		r := f.send(t, http.MethodPost, "application/json", secretClientMetadata, bearer("initial"))
		requireCreated(t, r)
		clientId, token := r.field("client_id").(string), r.field("registration_access_token").(string)
		requireInformation(t, f.read(t, clientId, bearer(token)))
		requireInformation(t, f.update(t, clientId, bearer(token), `{"client_id":"`+clientId+`","grant_types":["client_credentials"]}`))
	})
}

func TestUpdateReplacesTheMetadata(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{})
	c := f.registerClient(t, `{"redirect_uris":["https://app.example/cb"],"client_name":"A","scope":"openid"}`)
	before := f.registration(t, c.clientId)

	r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","redirect_uris":["https://app.example/other"],"client_uri":"https://app.example"}`)
	requireInformation(t, r)
	if _, ok := r.body["client_secret"]; ok {
		t.Fatalf("an update answered a secret: %s", r.raw)
	}
	if r.field("registration_access_token") != c.token || r.field("client_id") != c.clientId || r.field("client_id_issued_at") != float64(testNow.Unix()) {
		t.Fatalf("response = %s", r.raw)
	}

	client, err := f.store.FindClientById(context.Background(), c.clientId)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(client.RedirectUris, []string{"https://app.example/other"}) || client.ClientUri != "https://app.example" {
		t.Fatalf("stored client = %+v", client)
	}
	// Members left out are cleared to their defaults.
	if client.ClientName != "" || !slices.Equal(client.AllowedScopes, []string{"api"}) {
		t.Fatalf("client_name = %q, scopes = %v", client.ClientName, client.AllowedScopes)
	}
	if _, ok := r.body["client_name"]; ok {
		t.Fatalf("client_name was answered: %s", r.raw)
	}
	registration := f.registration(t, c.clientId)
	if registration.Revision != 2 || registration.RegistrationAccessTokenDigest != before.RegistrationAccessTokenDigest || !registration.RegistrationTime.Equal(before.RegistrationTime) {
		t.Fatalf("registration = %+v", registration)
	}
	if !reflect.DeepEqual(registration.Client.ClientSecrets, before.Client.ClientSecrets) {
		t.Fatal("the secrets changed")
	}
	for name, value := range clientMetadata(registration.Client) {
		if fmt.Sprint(r.field(name)) != fmt.Sprint(value) {
			t.Fatalf("%s = %v in the response, %v stored", name, r.field(name), value)
		}
	}
	requireLogsHold(t, f, c.token, c.secret)
}

func TestUpdateKeepsWhatTheServerManages(t *testing.T) {
	t.Parallel()

	t.Run("a disabled client stays disabled", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.setRegistration(t, func(registration *models.ClientRegistration) { registration.Client.Enabled = false })

		requireInformation(t, f.read(t, c.clientId, bearer(c.token)))
		requireInformation(t, f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"]}`))
		if f.registration(t, c.clientId).Client.Enabled {
			t.Fatal("the update enabled the client")
		}
	})
	t.Run("a secret client keeps its secrets", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post","client_secret":"`+c.secret+`"}`)
		requireInformation(t, r)
		if _, ok := r.body["client_secret"]; ok {
			t.Fatalf("a secret was answered: %s", r.raw)
		}
		secrets := f.registration(t, c.clientId).Client.ClientSecrets
		if len(secrets) != 1 || secrets[0].Value != utils.Sha256(c.secret) {
			t.Fatalf("secrets = %+v", secrets)
		}
	})
	t.Run("a secret client without secrets is not issued one", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{validator: permissiveValidator{}})
		c := f.registerClient(t, secretClientMetadata)
		f.setRegistration(t, func(registration *models.ClientRegistration) { registration.Client.ClientSecrets = nil })
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"]}`)
		requireInformation(t, r)
		if _, ok := r.body["client_secret"]; ok || len(f.registration(t, c.clientId).Client.ClientSecrets) != 0 {
			t.Fatalf("a secret was issued: %s", r.raw)
		}
	})
	t.Run("a client giving up its secret loses it", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{features: allFeatures})
		c := f.registerClient(t, secretClientMetadata)
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"],
			"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]}}`)
		requireInformation(t, r)
		client := f.registration(t, c.clientId).Client
		if len(client.ClientSecrets) != 0 || client.TokenEndpointAuthMethod != "private_key_jwt" {
			t.Fatalf("client = %+v", client)
		}
		if _, ok := r.body["client_secret"]; ok {
			t.Fatalf("a secret was answered: %s", r.raw)
		}
	})
	t.Run("a client taking up a secret is issued one", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, `{"token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]}`)
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://app.example/cb"]}`)
		requireInformation(t, r)
		secret, _ := r.field("client_secret").(string)
		if len(secret) != 43 || r.field("client_secret_expires_at") != float64(0) {
			t.Fatalf("response = %s", r.raw)
		}
		client := f.registration(t, c.clientId).Client
		if len(client.ClientSecrets) != 1 || client.ClientSecrets[0].Value != utils.Sha256(secret) || !client.RequireClientSecret || len(client.AllowedCorsOrigins) != 0 {
			t.Fatalf("client = %+v", client)
		}
		requireLogsHold(t, f, secret)
	})
}

// An update maps the cross-origin origins and the consent requirement as a
// registration does.
func TestUpdateOfAPublicClient(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		publicClientCors bool
		wantOrigins      []string
	}{
		"cross-origin origins off by default": {},
		"cross-origin origins turned on": {
			publicClientCors: true,
			wantOrigins:      []string{"https://spa.example"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{publicClientCors: tc.publicClientCors})
			c := f.registerClient(t, `{"token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]}`)
			f.setRegistration(t, func(registration *models.ClientRegistration) {
				registration.Client.RequireConsent = false
				registration.Client.AllowedCorsOrigins = []string{"https://stale.example"}
			})

			r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","token_endpoint_auth_method":"none","redirect_uris":["https://spa.example/cb"]}`)
			requireInformation(t, r)
			for _, member := range []string{"allowed_cors_origins", "require_consent"} {
				if _, ok := r.body[member]; ok {
					t.Fatalf("%s is echoed", member)
				}
			}
			client := f.registration(t, c.clientId).Client
			if !client.RequireConsent {
				t.Fatal("RequireConsent = false after the update, want true")
			}
			if !slices.Equal(client.AllowedCorsOrigins, tc.wantOrigins) {
				t.Fatalf("AllowedCorsOrigins = %v, want %v", client.AllowedCorsOrigins, tc.wantOrigins)
			}
		})
	}
}

// An update of a secret client requires consent too.
func TestUpdateOfASecretClientRequiresConsent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{publicClientCors: true})
	c := f.registerClient(t, secretClientMetadata)
	f.setRegistration(t, func(registration *models.ClientRegistration) {
		registration.Client.RequireConsent = false
		registration.Client.AllowedCorsOrigins = []string{"https://stale.example"}
	})

	requireInformation(t, f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","redirect_uris":["https://app.example/cb"]}`))
	client := f.registration(t, c.clientId).Client
	if !client.RequireConsent || len(client.AllowedCorsOrigins) != 0 {
		t.Fatalf("RequireConsent = %v, AllowedCorsOrigins = %v", client.RequireConsent, client.AllowedCorsOrigins)
	}
}

// The validator sees the client as it is written back.
func TestUpdateValidatesTheClientAsStored(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		register string
		update   string
		disable  bool
	}{
		"kept secret": {
			register: secretClientMetadata,
			update:   `{"grant_types":["client_credentials"],"client_name":"B"}`,
			disable:  true,
		},
		"issued secret": {
			register: `{"token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]}`,
			update:   `{"redirect_uris":["https://app.example/cb"]}`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			validator := &recordingValidator{}
			f := newFixture(t, fixtureOptions{validator: validator})
			c := f.registerClient(t, tc.register)
			if tc.disable {
				f.setRegistration(t, func(registration *models.ClientRegistration) { registration.Client.Enabled = false })
			}
			body := `{"client_id":"` + c.clientId + `",` + strings.TrimPrefix(tc.update, "{")
			requireInformation(t, f.update(t, c.clientId, bearer(c.token), body))
			if len(validator.seen) != 2 {
				t.Fatalf("validated %d times", len(validator.seen))
			}
			seen, err := storage.EncodeClient(validator.seen[1])
			if err != nil {
				t.Fatal(err)
			}
			stored, err := storage.EncodeClient(f.registration(t, c.clientId).Client)
			if err != nil {
				t.Fatal(err)
			}
			if string(seen) != string(stored) {
				t.Fatalf("validated %s, stored %s", seen, stored)
			}
			if validator.seen[1].ClientId != c.clientId || validator.seen[1].Enabled == tc.disable || len(validator.seen[1].ClientSecrets) != 1 {
				t.Fatalf("validated client = %+v", validator.seen[1])
			}
		})
	}
}

func TestUpdateRefusals(t *testing.T) {
	t.Parallel()
	profile := allFeatures
	profile.highSecurityProfile = true
	compliant := `"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]},"dpop_bound_access_tokens":true,
		"require_pushed_authorization_requests":true,"redirect_uris":["https://app.example/cb"]`

	tests := map[string]struct {
		features  features
		validator bool
		register  string
		// body follows the client_id member; noClientId sends it alone.
		body       string
		noClientId bool
		code       string
	}{
		"registration_access_token":  {body: `"registration_access_token":"x","grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"registration_client_uri":    {body: `"registration_client_uri":"https://op.example/connect/register","grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"client_secret_expires_at":   {body: `"client_secret_expires_at":0,"grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"client_id_issued_at":        {body: `"client_id_issued_at":1,"grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"no client_id":               {noClientId: true, body: `{"grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"another client_id":          {noClientId: true, body: `{"client_id":"other","grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"client_id not a string":     {noClientId: true, body: `{"client_id":1,"grant_types":["client_credentials"]}`, code: "invalid_client_metadata"},
		"wrong client_secret":        {body: `"client_secret":"wrong","grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"client_secret not a string": {body: `"client_secret":1,"grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"client_secret of a client without secret": {
			register: `{"token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]}`,
			body:     `"client_secret":"x","token_endpoint_auth_method":"none","redirect_uris":["https://app.example/cb"]`,
			code:     "invalid_client_metadata",
		},
		"not an object":                        {noClientId: true, body: `[]`, code: "invalid_client_metadata"},
		"unsupported grant type":               {body: `"grant_types":["password"]`, code: "invalid_client_metadata"},
		"invalid redirect uri":                 {body: `"redirect_uris":["https://app.example/cb#x"]`, code: "invalid_redirect_uri"},
		"software statement":                   {body: `"software_statement":"x","grant_types":["client_credentials"]`, code: "unapproved_software_statement"},
		"feature not enabled":                  {body: `"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]},"grant_types":["client_credentials"]`, code: "invalid_client_metadata"},
		"profile conflict":                     {features: profile, register: `{` + compliant + `}`, body: `"token_endpoint_auth_method":"client_secret_basic","dpop_bound_access_tokens":true,"redirect_uris":["https://app.example/cb"]`, code: "invalid_client_metadata"},
		"profile conflict, replaced validator": {features: profile, validator: true, register: `{` + compliant + `}`, body: `"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"a","y":"b"}]},"redirect_uris":["https://app.example/cb"]`, code: "invalid_client_metadata"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := fixtureOptions{features: tc.features}
			if tc.validator {
				options.validator = permissiveValidator{}
			}
			f := newFixture(t, options)
			register := tc.register
			if register == "" {
				register = secretClientMetadata
			}
			c := f.registerClient(t, register)
			before := f.registration(t, c.clientId)
			body := tc.body
			if !tc.noClientId {
				body = `{"client_id":"` + c.clientId + `",` + body + `}`
			}

			r := f.update(t, c.clientId, bearer(c.token), body)
			if r.status != http.StatusBadRequest || r.field("error") != tc.code {
				t.Fatalf("status = %d, error = %v, want 400 %s: %s", r.status, r.field("error"), tc.code, r.raw)
			}
			if f.store.updateCount() != 0 {
				t.Fatalf("the store was updated %d times", f.store.updateCount())
			}
			requireUnchanged(t, f, before)
		})
	}

	t.Run("compliant metadata under the high security profile", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{features: profile})
		c := f.registerClient(t, `{`+compliant+`}`)
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`",`+compliant+`,"client_name":"B"}`)
		requireInformation(t, r)
		client := f.registration(t, c.clientId).Client
		if conflicts := validators_impl.HighSecurityProfileConflicts(client); len(conflicts) != 0 {
			t.Fatalf("the updated client conflicts with the profile: %v", conflicts)
		}
		if client.AuthorizationCodeLifetime != validators_impl.HighSecurityProfileMaxAuthorizationCodeLifetime {
			t.Fatalf("AuthorizationCodeLifetime = %d", client.AuthorizationCodeLifetime)
		}
		if client.ClientName != "B" {
			t.Fatalf("ClientName = %q", client.ClientName)
		}
	})
	t.Run("the right client_secret is accepted", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","client_secret":"`+c.secret+`","grant_types":["client_credentials"]}`)
		requireInformation(t, r)
		if _, ok := r.body["client_secret"]; ok {
			t.Fatalf("a secret was answered: %s", r.raw)
		}
	})
	t.Run("an oversized body", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		body := `{"client_id":"` + c.clientId + `","client_name":"` + strings.Repeat("a", maxRequestBodyBytes) + `"}`
		if r := f.update(t, c.clientId, bearer(c.token), body); r.status != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", r.status)
		}
		if f.store.updateCount() != 0 {
			t.Fatal("the store was updated")
		}
	})
}

func TestUpdateRetriesRevisionConflicts(t *testing.T) {
	t.Parallel()

	t.Run("one conflict", func(t *testing.T) {
		t.Parallel()
		validator := &recordingValidator{}
		f := newFixture(t, fixtureOptions{validator: validator})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onUpdate = conflicts(1)

		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"],"client_name":"B"}`)
		requireInformation(t, r)
		if f.store.updateCount() != 2 || len(validator.seen) != 3 {
			t.Fatalf("updates = %d, validations = %d, want 2 and 3", f.store.updateCount(), len(validator.seen))
		}
		if validator.seen[1] == validator.seen[2] {
			t.Fatal("the retry reused the client of the first attempt")
		}
		registration := f.registration(t, c.clientId)
		if registration.Revision != 2 || registration.Client.ClientName != "B" {
			t.Fatalf("registration = %+v", registration)
		}
	})
	t.Run("a concurrent rotation of the presented secret", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onUpdate = func(update int) error {
			if update == 1 {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					if _, err := issueSecret(registration.Client); err != nil {
						t.Fatal(err)
					}
				})
			}
			return nil
		}
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","client_secret":"`+c.secret+`","grant_types":["client_credentials"]}`)
		if r.status != http.StatusBadRequest || r.field("error") != "invalid_client_metadata" {
			t.Fatalf("status = %d: %s", r.status, r.raw)
		}
		if f.store.updateCount() != 1 {
			t.Fatalf("updates = %d, want 1", f.store.updateCount())
		}
	})
	t.Run("a concurrent change to a client without secret", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		f.store.onUpdate = func(update int) error {
			if update == 1 {
				f.setRegistration(t, func(registration *models.ClientRegistration) {
					registration.Client.RequireClientSecret = false
					registration.Client.ClientSecrets = nil
				})
			}
			return nil
		}
		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"]}`)
		requireInformation(t, r)
		secret, _ := r.field("client_secret").(string)
		client := f.registration(t, c.clientId).Client
		if secret == "" || len(client.ClientSecrets) != 1 || client.ClientSecrets[0].Value != utils.Sha256(secret) {
			t.Fatalf("the retry did not apply the rules to the reloaded client: %s", r.raw)
		}
	})
	t.Run("conflicts exhaust the attempts", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, fixtureOptions{})
		c := f.registerClient(t, secretClientMetadata)
		before := f.registration(t, c.clientId)
		f.store.onUpdate = conflicts(-1)

		r := f.update(t, c.clientId, bearer(c.token), `{"client_id":"`+c.clientId+`","grant_types":["client_credentials"],"client_name":"B"}`)
		requireServerError(t, f, r)
		if f.store.updateCount() != managementAttempts {
			t.Fatalf("updates = %d, want %d", f.store.updateCount(), managementAttempts)
		}
		requireUnchanged(t, f, before)
		requireLogsHold(t, f, c.token, c.secret)
	})
}

func TestUsesSecretFollowsTheRenderedMethod(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"none", "client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"} {
		registered, refusal := clientFromMetadata(metadataRequest{"token_endpoint_auth_method": []byte(`"` + method + `"`), "grant_types": []byte(`["client_credentials"]`)}, Options{}, false, nil)
		if refusal != nil {
			t.Fatalf("%s: %v", method, refusal)
		}
		if usesSecret(registered.client) != registered.issueSecret {
			t.Fatalf("%s: usesSecret = %v, issueSecret = %v", method, usesSecret(registered.client), registered.issueSecret)
		}
	}
}
