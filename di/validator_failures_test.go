// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const hostDetail = "detail of the host"

// undecided are the ways a validator of the host says that it cannot decide.
var undecided = map[string]error{
	"unavailable":       fmt.Errorf(hostDetail+": %w", validators.ErrUnavailable),
	"server_error":      fmt.Errorf(hostDetail+": %w", wicket.AuthorizeErrorsServerError),
	"next to a refusal": errors.Join(errors.New(hostDetail), wicket.ProtectedResourceErrorsInvalidToken, wicket.TokenErrorsInvalidGrant, wicket.TokenErrorsInvalidRequest, wicket.AuthorizeErrorsAccessDenied, wicket.BackchannelAuthenticationErrorsUnknownUserId, validators.ErrUnavailable),
	"without equality":  errors.Join(listError{"a"}, validators.ErrUnavailable),
}

// switchedTokens is a token validator of the host that fails while it is on.
type switchedTokens struct {
	on  *bool
	err error
}

func (s switchedTokens) ValidateAccessToken(r *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	if *s.on {
		r.Error = s.err
	}
	return r
}

func (s switchedTokens) ValidateIdentityToken(r *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	return s.ValidateAccessToken(r)
}

func serveBearer(h http.Handler, method, target, bearer string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// requireUnavailable checks the log of one request: message once at ERROR and
// count records of that level, none of any level with the text of the host.
func requireUnavailable(t *testing.T, name string, records []recordedEntry, message string, count int) {
	t.Helper()
	faults, seen := atLeast(records, slog.LevelError), 0
	for _, record := range faults {
		if record.message == message {
			seen++
		}
	}
	if seen != 1 || len(faults) != count {
		t.Errorf("%s: %d records at ERROR, %d of them %q, want %d and 1: %v", name, len(faults), seen, message, count, faults)
	}
	if strings.Contains(fmt.Sprint(records), hostDetail) {
		t.Errorf("%s: the log holds the text of the host: %v", name, records)
	}
}

func allowPushedRequests(c *di.ServerConfig) {
	c.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	c.SetPushedAuthorizationDataProtectionProvider(reversible{})
	c.EnablePushedAuthorizationRequests(pushedauth.Options{})
}

func TestUnavailableTokenValidator(t *testing.T) {
	const failed = "custom token validator failed"
	for name, failure := range undecided {
		for _, reference := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s reference=%v", name, reference), func(t *testing.T) {
				on, log := false, &recordedLog{}
				h, storeCode := codeServer(t, func(s *setup) {
					s.config.SetLogger(slog.New(log))
					s.config.SetCustomTokenValidator(switchedTokens{&on, failure})
					s.config.SetBackchannelAuthenticationUserValidator(nil)
					s.resource.ApiSecrets = []*models.Secret{{Value: utils.Sha256("api"), Type: "SharedSecret"}}
					if reference {
						s.client.AccessTokenType = wicket.AccessTokenTypeReference
					}
					s.options.UserInteraction.LogoutUrl = "/logout"
					allowPushedRequests(s.config)
				})
				storeCode("the-code")
				_, body := post(h, "/connect/token", "grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb")
				access, hint := fmt.Sprint(body["access_token"]), fmt.Sprint(body["id_token"])
				authorize, _ := url.Parse(authorizeUrl)
				form := authorize.Query()
				form.Set("client_secret", "secret")
				form.Set("id_token_hint", hint)
				_, pushed := postForm(h, "/connect/pushedauthorization", form)
				pushedUrl := "https://issuer.example/connect/authorize?client_id=app&request_uri=" + url.QueryEscape(fmt.Sprint(pushed["request_uri"]))
				const logout = "https://issuer.example/connect/endsession?id_token_hint="
				if w := serveBearer(h, "GET", logout+hint, ""); w.Code != 302 || !strings.Contains(w.Header().Get("Location"), "logoutId=") {
					t.Fatalf("logout without a failure: %d %s", w.Code, w.Header().Get("Location"))
				}

				on = true
				log.take()
				for _, call := range []struct {
					name  string
					serve func() *httptest.ResponseRecorder
					count int
				}{
					{"userinfo", func() *httptest.ResponseRecorder {
						return serveBearer(h, "GET", "https://issuer.example/connect/userinfo", access)
					}, 2},
					{"introspection", func() *httptest.ResponseRecorder {
						return postRaw(h, "/connect/introspect", url.Values{"client_id": {"orders"}, "client_secret": {"api"}, "token": {access}})
					}, 2},
					{"authorize", func() *httptest.ResponseRecorder {
						return serveBearer(h, "GET", authorizeUrl+"&id_token_hint="+hint, "")
					}, 3},
					{"ciba", func() *httptest.ResponseRecorder {
						return postRaw(h, "/connect/ciba", url.Values{"client_id": {"app"}, "client_secret": {"secret"}, "scope": {"openid"}, "id_token_hint": {hint}})
					}, 3},
					{"pushed", func() *httptest.ResponseRecorder { return serveBearer(h, "GET", pushedUrl, "") }, 3},
				} {
					w := call.serve()
					if w.Code != 500 || w.Body.String() != "Internal Server Error\n" || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Cache-Control") != "no-store" {
						t.Errorf("%s: %d %v %q", call.name, w.Code, w.Header(), w.Body)
					}
					requireUnavailable(t, call.name, log.take(), failed, call.count)
				}
				// The user can sign out, as with an invalid hint.
				w := serveBearer(h, "GET", logout+hint, "")
				if location := w.Header().Get("Location"); w.Code != 302 || !strings.HasSuffix(location, "/logout") {
					t.Errorf("logout: %d %q", w.Code, location)
				}
				requireUnavailable(t, "logout", log.take(), failed, 1)

				on = false
				if w := serveBearer(h, "GET", pushedUrl, ""); w.Code != 302 || !strings.Contains(w.Header().Get("Location"), "/login") {
					t.Errorf("the pushed request is used up: %d %s", w.Code, w.Header().Get("Location"))
				}
				if w := serveBearer(h, "GET", "https://issuer.example/connect/userinfo", access); w.Code != 200 {
					t.Errorf("userinfo after the failure: %d", w.Code)
				}
			})
		}
	}
}

func postRaw(h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://issuer.example"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", formContentType)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// A validator can say in two places what it decided. A failure in one of them
// is not hidden by a refusal in the other.
func TestUnavailableTokenRequestValidators(t *testing.T) {
	refusal := fmt.Errorf(hostDetail+": %w", wicket.TokenErrorsAccessDenied)
	for name, failure := range undecided {
		for way, tc := range map[string]struct{ set, returned error }{
			"returned":                 {nil, failure},
			"set":                      {failure, nil},
			"returned after a refusal": {refusal, failure},
			"set, a refusal returned":  {failure, refusal},
			"set, an unknown returned": {failure, errors.New(hostDetail)},
			"returned, an unknown set": {errors.New(hostDetail), failure},
			"both":                     {failure, failure},
		} {
			grant := func(result **validators_models.GrantValidationResult) error {
				*result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(user("alice")))
				(*result).Error, (*result).Description = tc.set, hostDetail
				return tc.returned
			}
			for _, call := range []struct {
				message   string
				configure func(*di.ServerConfig)
				form      []string
			}{
				{"custom request validator failed", func(c *di.ServerConfig) {
					c.SetCustomTokenRequestValidator(tokenRequests(func(c *validators_contexts.CustomTokenRequestValidationContext) error {
						c.Result.Error, c.Result.Description = tc.set, hostDetail
						return tc.returned
					}))
				}, []string{"grant_type", "client_credentials", "scope", "api.read"}},
				{"extension grant validator failed", func(c *di.ServerConfig) {
					c.SetExtensionGrantValidators([]validators.ExtensionGrantValidator{grantRequests(func(c *validators_contexts.ExtensionGrantValidationContext) error {
						return grant(&c.Result)
					})})
				}, []string{"grant_type", "urn:example:grant", "scope", "api.read"}},
				{"resource owner password validator failed", func(c *di.ServerConfig) {
					c.SetResourceOwnerValidator(passwordRequests(func(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
						return grant(&c.Result)
					}))
				}, []string{"grant_type", "password", "username", "a", "password", "b", "scope", "api.read"}},
			} {
				t.Run(call.message+"/"+name+"/"+way, func(t *testing.T) {
					log := &recordedLog{}
					h := tokenServer(t, func(s *setup) {
						s.config.SetLogger(slog.New(log))
						call.configure(s.config)
					})
					log.take()
					if code, body := post(h, "/connect/token", call.form...); code != 500 || body != nil {
						t.Errorf("%d %v", code, body)
					}
					requireUnavailable(t, "token", log.take(), call.message, 2)
				})
			}
		}
	}
}

// A failure uses up a code, but neither a refresh token nor an approved
// backchannel request.
func TestUnavailableTokenRequestValidatorAndTheGrant(t *testing.T) {
	on := false
	var root *di.Root
	h, storeCode := codeServer(t, func(s *setup) {
		root = s.root
		s.config.SetCustomTokenRequestValidator(tokenRequests(func(*validators_contexts.CustomTokenRequestValidationContext) error {
			if on {
				return validators.ErrUnavailable
			}
			return nil
		}))
	})
	storeCode("the-code")
	_, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "openid offline_access")
	refresh := fmt.Sprint(body["refresh_token"])
	_, body = post(h, "/connect/ciba", "scope", "openid", "login_hint", "alice")
	id := fmt.Sprint(body["auth_req_id"])
	if err := root.NewBackchannelAuthenticationDecisionService().Approve(context.Background(), id, nil, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		form  []string
		after int
	}{
		"code":    {[]string{"grant_type", "authorization_code", "code", "the-code", "redirect_uri", "https://app.example/cb"}, 400},
		"refresh": {[]string{"grant_type", "refresh_token", "refresh_token", refresh}, 200},
		"ciba":    {[]string{"grant_type", wicket.GrantTypeBackchannelAuthentication, "auth_req_id", id}, 200},
	} {
		on = true
		if code, body := post(h, "/connect/token", tc.form...); code != 500 {
			t.Errorf("%s: %d %v", name, code, body)
		}
		on = false
		if code, body := post(h, "/connect/token", tc.form...); code != tc.after {
			t.Errorf("%s after the failure: %d %v, want %d", name, code, body, tc.after)
		}
	}
}

func TestUnavailableRequestValidators(t *testing.T) {
	for name, failure := range undecided {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			h, _ := codeServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(log))
				s.config.SetCustomAuthorizeRequestValidator(authorizeRequests(func() error { return failure }))
				s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{func(*validators_models.BackchannelAuthenticationUserValidationContext) error { return failure }})
				allowPushedRequests(s.config)
			})
			authorize, _ := url.Parse(authorizeUrl)
			form := authorize.Query()
			form.Set("client_secret", "secret")
			log.take()
			for _, call := range []struct {
				name, message string
				w             func() *httptest.ResponseRecorder
				count         int
			}{
				{"authorize", "custom request validator failed", func() *httptest.ResponseRecorder { return serveBearer(h, "GET", authorizeUrl, "") }, 2},
				{"pushed", "custom request validator failed", func() *httptest.ResponseRecorder { return postRaw(h, "/connect/pushedauthorization", form) }, 1},
				{"ciba", "Backchannel authentication user validation failed", func() *httptest.ResponseRecorder {
					return postRaw(h, "/connect/ciba", url.Values{"client_id": {"app"}, "client_secret": {"secret"}, "scope": {"openid"}, "login_hint": {"a"}})
				}, 2},
			} {
				if w := call.w(); w.Code != 500 || strings.Contains(w.Body.String(), hostDetail) {
					t.Errorf("%s: %d %q", call.name, w.Code, w.Body)
				}
				requireUnavailable(t, call.name, log.take(), call.message, call.count)
			}
		})
	}
}

// The validator of CIBA users has the context of the request, so its failure
// is logged like that of a store.
func TestUnavailableBackchannelUsersOfACallerThatLeft(t *testing.T) {
	for name, leaving := range departures {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(log))
				s.config.SetBackchannelAuthenticationUserValidator(contextUsers(func(ctx context.Context) error {
					return errors.Join(validators.ErrUnavailable, leaving.fail(ctx))
				}))
			})
			if leaving.leave > 0 {
				time.AfterFunc(leaving.leave, leave)
			}
			r := httptest.NewRequestWithContext(ctx, "POST", "https://issuer.example/connect/ciba", strings.NewReader("client_id=app&client_secret=secret&scope=openid&login_hint=a"))
			r.Header.Set("Content-Type", formContentType)
			log.take()
			h.ServeHTTP(httptest.NewRecorder(), r)
			for _, record := range log.take() {
				if record.message == "Backchannel authentication user validation failed" && record.level == leaving.want {
					return
				}
			}
			t.Errorf("no record at %s", leaving.want)
		})
	}
}

type contextUsers func(context.Context) error

func (f contextUsers) Validate(ctx context.Context, _ *validators_models.BackchannelAuthenticationUserValidationContext) error {
	return f(ctx)
}

// The jti of a signed request object is registered before the validator of the
// users runs: the client has to sign its retry anew.
func TestUnavailableBackchannelUsersAndTheRequestObject(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := jwk.Import(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	registered, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	h := tokenServer(t, func(s *setup) {
		s.config.SetReplayRegistry(replay.NewMemoryRegistry())
		s.config.RequireAsymmetricRequestObjects()
		s.client.ClientSecrets = append(s.client.ClientSecrets, &models.Secret{Type: wicket.SecretTypesJsonWebKey, Value: string(registered)})
		s.client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
		s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{func(*validators_models.BackchannelAuthenticationUserValidationContext) error {
			if on {
				return validators.ErrUnavailable
			}
			return nil
		}})
	})
	signed := func(jti string) string {
		now := time.Now()
		payload, err := json.Marshal(map[string]any{"iss": "app", "aud": "https://issuer.example", "jti": jti, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scope": "openid", "login_hint": "alice"})
		if err != nil {
			t.Fatal(err)
		}
		object, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key))
		if err != nil {
			t.Fatal(err)
		}
		return string(object)
	}
	first := signed("first")
	if code, body := post(h, "/connect/ciba", "request", first); code != 500 {
		t.Fatalf("during the failure: %d %v", code, body)
	}
	on = false
	if code, body := post(h, "/connect/ciba", "request", first); code != 400 || body["error"] != "invalid_request" {
		t.Errorf("the same object again: %d %v", code, body)
	}
	if code, body := post(h, "/connect/ciba", "request", signed("second")); code != 200 {
		t.Errorf("an object with a new jti: %d %v", code, body)
	}
}
