// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

const (
	signedApi         = "signed.api"
	withheldMessage   = "signing credential withheld: its algorithm is not permitted"
	rs256KeyId        = "a-rs256-key"
	ps256KeyId        = "m-ps256-key"
	serverErrorAnswer = "Internal Server Error"
)

// rotatingStore is a host signing credential store whose credential changes
// while the server runs; without one it answers that it holds none.
type rotatingStore struct {
	mu         sync.Mutex
	credential *tokens.SigningCredentials
}

func (s *rotatingStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credential, nil
}

func (s *rotatingStore) rotateTo(credential *tokens.SigningCredentials) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credential = credential
}

// logBuffer collects log output written by concurrent requests.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func rsaCredential(t *testing.T, algorithm, kid string) *tokens.SigningCredentials {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := tokens.NewSigningCredentials(key, tokens.WithAlgorithm(algorithm), tokens.WithKid(kid))
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// rotationScene serves a client that obtains identity, access and refresh
// tokens and an API that introspects them. The signing credentials come from
// two stores: first holds PS256 at Freeze, second holds nothing.
type rotationScene struct {
	*scene
	first, second *rotatingStore
	rs256, ps256  *tokens.SigningCredentials
	logs          *logBuffer
}

type rotationOptions struct {
	profileOff  bool
	consumption services.RefreshTokenConsumption
	client      func(*storage_models.Client)
	api         func(*storage_models.ApiResource)
	configure   func(*integration_common.WicketPipeline)
}

func newRotationScene(t *testing.T, o rotationOptions) *rotationScene {
	t.Helper()
	r := &rotationScene{
		first:  &rotatingStore{},
		second: &rotatingStore{},
		rs256:  rsaCredential(t, "RS256", rs256KeyId),
		ps256:  rsaCredential(t, "PS256", ps256KeyId),
		logs:   &logBuffer{},
	}
	r.first.rotateTo(r.ps256)
	r.scene = newScene(t, sceneOptions{
		profileOff: o.profileOff,
		clients: func(assertionKey ecKey) []*storage_models.Client {
			client := compliantClient(fapiClient, assertionKey)
			client.AllowedScopes = append(client.AllowedScopes, "api")
			client.AllowOfflineAccess = true
			if o.client != nil {
				o.client(client)
			}
			return []*storage_models.Client{client}
		},
		configure: func(p *integration_common.WicketPipeline) {
			scope := storage_models.NewApiScope()
			scope.Name = "api"
			p.ApiScopes = append(p.ApiScopes, scope)
			secret := storage_models.NewSecret()
			secret.Value = utils.Sha256(sharedSecret)
			api := storage_models.NewApiResource()
			api.Name = signedApi
			api.Scopes = []string{"api"}
			api.ApiSecrets = []*storage_models.Secret{secret}
			if o.api != nil {
				o.api(api)
			}
			p.ApiResources = append(p.ApiResources, api)
			for _, credential := range []*tokens.SigningCredentials{r.rs256, r.ps256} {
				p.AddValidationKey([]*models.SecurityKeyInfo{{
					Key:              credential.Key.(crypto.Signer).Public(),
					KeyId:            credential.Kid,
					SigningAlgorithm: credential.Algorithm,
				}})
			}
			cfg := p.Root.ServerConfig()
			cfg.SetLogger(slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			cfg.SetRefreshTokenConsumption(o.consumption)
			if o.configure != nil {
				o.configure(p)
			}
		},
	})
	// The host's stores replace the developer credential, which Freeze
	// accepted; the container asks for them on every request.
	r.pipeline.SigningCredentialStores = []storage.SigningCredentialStore{r.first, r.second}
	r.login()
	return r
}

// tokenRequest sends a token request with client authentication and a proof
// and returns the reply with its body as text.
func (r *rotationScene) tokenRequest(values url.Values) (reply, string) {
	r.t.Helper()
	request, err := http.NewRequest(http.MethodPost, r.pipeline.TestServer.URL+integration_common.TokenEndpoint,
		strings.NewReader(r.authenticate(fapiClient, values).Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(wicket.DPoPHeaderName, r.proof())
	return r.send(request)
}

func (r *rotationScene) send(request *http.Request) (reply, string) {
	r.t.Helper()
	response, err := r.client().Do(request)
	if err != nil {
		r.t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	answer := reply{status: response.StatusCode, header: response.Header}
	_ = json.Unmarshal(raw, &answer.body)
	return answer, string(raw)
}

// code authorizes the client for scope.
func (r *rotationScene) code(scope string) string {
	r.t.Helper()
	parameters := authorizationParameters(fapiClient)
	parameters.Set(wicket.AuthorizeRequestScope, scope)
	pushed := r.push(r.authenticate(fapiClient, parameters))
	if pushed.status != http.StatusCreated {
		r.t.Fatalf("push: status %d body %v", pushed.status, pushed.body)
	}
	status, location := r.browse(r.authorizeUrl(url.Values{
		wicket.AuthorizeRequestClientId:   {fapiClient},
		wicket.AuthorizeRequestRequestUri: {pushed.field("request_uri")},
	}))
	if location == nil || location.Query().Get("code") == "" {
		r.t.Fatalf("authorize answered %d to %v", status, location)
	}
	return location.Query().Get("code")
}

func (r *rotationScene) redeem(code string) (reply, string) {
	r.t.Helper()
	return r.tokenRequest(url.Values{
		"grant_type":    {wicket.GrantTypeAuthorizationCode},
		"code":          {code},
		"redirect_uri":  {redirectUriOf(fapiClient)},
		"code_verifier": {codeVerifier},
	})
}

func (r *rotationScene) refresh(token string) (reply, string) {
	r.t.Helper()
	return r.tokenRequest(url.Values{"grant_type": {wicket.GrantTypeRefreshToken}, "refresh_token": {token}})
}

func (r *rotationScene) machineToken() (reply, string) {
	r.t.Helper()
	return r.tokenRequest(url.Values{"grant_type": {wicket.GrantTypeClientCredentials}, "scope": {"api"}})
}

func algorithmOf(t *testing.T, token string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Algorithm string `json:"alg"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("%v in the header of a token", err)
	}
	return header.Algorithm
}

func requireServerError(t *testing.T, what string, answer reply, body string) {
	t.Helper()
	if answer.status != http.StatusInternalServerError || strings.TrimSpace(body) != serverErrorAnswer {
		t.Errorf("%s: status %d body %s, want 500 %s", what, answer.status, body, serverErrorAnswer)
	}
	if !strings.Contains(answer.header.Get("Cache-Control"), "no-store") {
		t.Errorf("%s: Cache-Control %q, want no-store", what, answer.header.Get("Cache-Control"))
	}
}

// requireSigned checks a successful reply and the algorithm of its tokens.
func requireSigned(t *testing.T, what string, answer reply, body, algorithm string, names ...string) {
	t.Helper()
	if answer.status != http.StatusOK {
		t.Fatalf("%s: status %d body %s, want 200", what, answer.status, body)
	}
	for _, name := range names {
		if got := algorithmOf(t, answer.field(name)); got != algorithm {
			t.Errorf("%s: the %s is signed with %s, want %s", what, name, got, algorithm)
		}
	}
}

// requireAdvertised checks both keys that name the server's signing
// algorithms; no algorithm means that they are absent.
func (r *rotationScene) requireAdvertised(algorithms ...string) {
	r.t.Helper()
	document := r.discovery()
	for _, key := range []string{wicket.DiscoveryIdTokenSigningAlgorithmsSupported, wicket.DiscoveryIntrospectionSigningAlgValuesSupported} {
		value, present := document[key]
		if present != (len(algorithms) > 0) || !slices.Equal(strings_(value), algorithms) {
			r.t.Errorf("%s = %v, want %v", key, value, algorithms)
		}
	}
}

func (r *rotationScene) withheld() []string {
	var lines []string
	for line := range strings.Lines(r.logs.String()) {
		if strings.Contains(line, withheldMessage) {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestCodeIsNotRedeemedWithAForeignSigningAlgorithm rotates the only signing
// credential to RS256 after Freeze.
func TestCodeIsNotRedeemedWithAForeignSigningAlgorithm(t *testing.T) {
	t.Parallel()
	r := newRotationScene(t, rotationOptions{})
	code := r.code("openid api")
	r.first.rotateTo(r.rs256)

	answer, body := r.redeem(code)
	requireServerError(t, "code", answer, body)
	r.requireAdvertised()

	r.first.rotateTo(r.ps256)
	answer, body = r.redeem(r.code("openid api"))
	requireSigned(t, "after the rotation was corrected", answer, body, "PS256", "id_token", "access_token")
	r.requireAdvertised("PS256")
}

// TestForeignSigningAlgorithmDoesNotUseUpARefreshToken refuses a refresh for
// want of a credential and redeems the same refresh token afterwards.
func TestForeignSigningAlgorithmDoesNotUseUpARefreshToken(t *testing.T) {
	t.Parallel()
	for name, consumption := range map[string]services.RefreshTokenConsumption{
		"kept":    services.RefreshTokenKeptOnRedemption,
		"marked":  services.RefreshTokenMarkedOnRedemption,
		"removed": services.RefreshTokenRemovedOnRedemption,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRotationScene(t, rotationOptions{consumption: consumption})
			issued, body := r.redeem(r.code("openid api offline_access"))
			requireSigned(t, "code", issued, body, "PS256", "id_token", "access_token")
			refreshToken := issued.field("refresh_token")
			if refreshToken == "" {
				t.Fatal("no refresh token")
			}

			r.first.rotateTo(r.rs256)
			answer, body := r.refresh(refreshToken)
			requireServerError(t, "refresh", answer, body)
			answer, body = r.machineToken()
			requireServerError(t, "client_credentials", answer, body)

			r.first.rotateTo(r.ps256)
			answer, body = r.refresh(refreshToken)
			requireSigned(t, "refresh after the rotation was corrected", answer, body, "PS256", "access_token")
		})
	}
}

func (r *rotationScene) introspect(token string) (reply, string) {
	r.t.Helper()
	request, err := http.NewRequest(http.MethodPost, r.pipeline.TestServer.URL+integration_common.IntrospectionEndpoint,
		strings.NewReader(url.Values{"token": {token}}.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	request.SetBasicAuth(signedApi, sharedSecret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", wicket.MediaTypesTokenIntrospectionJwt)
	return r.send(request)
}

func TestIntrospectionIsNotSignedWithAForeignAlgorithm(t *testing.T) {
	t.Parallel()
	r := newRotationScene(t, rotationOptions{})
	issued, body := r.machineToken()
	requireSigned(t, "client_credentials", issued, body, "PS256", "access_token")

	answer, body := r.introspect(issued.field("access_token"))
	if answer.status != http.StatusOK || algorithmOf(t, body) != "PS256" {
		t.Fatalf("introspection: status %d body %s, want a PS256 JWT", answer.status, body)
	}
	r.first.rotateTo(r.rs256)
	answer, body = r.introspect(issued.field("access_token"))
	requireServerError(t, "introspection", answer, body)
}

// TestLogoutTokenIsNotSignedWithAForeignAlgorithm signs out while no
// credential serves the client: the user is signed out, the client gets
// nothing.
func TestLogoutTokenIsNotSignedWithAForeignAlgorithm(t *testing.T) {
	t.Parallel()
	for name, withheld := range map[string]bool{"PS256 kept": false, "rotated to RS256": true, "client that lists RS256 only": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var relyingParty *storage_models.Client
			r := newRotationScene(t, rotationOptions{
				client: func(client *storage_models.Client) {
					relyingParty = client
					client.BackChannelLogoutUri = "https://" + fapiClient + "/logout"
				},
				configure: func(p *integration_common.WicketPipeline) {
					options := godi.GetRequired[*config_options.WicketOptions](p.Root)
					options.ServerSideSessions.Enabled = true
					options.ServerSideSessions.CookieSecure = false
					options.UserInteraction.LogoutUrl = wicket.UIConstantsDefaultRoutePathsLogout
				},
			})
			var mu sync.Mutex
			var delivered []string
			r.pipeline.BackChannelMessageHandler.OnInvoke = func(request *http.Request) error {
				if err := request.ParseForm(); err != nil {
					return err
				}
				mu.Lock()
				defer mu.Unlock()
				delivered = append(delivered, request.PostForm.Get("logout_token"))
				return nil
			}
			issued, body := r.redeem(r.code("openid"))
			requireSigned(t, "code", issued, body, "PS256", "id_token")
			switch name {
			case "rotated to RS256":
				r.first.rotateTo(r.rs256)
			case "client that lists RS256 only":
				r.second.rotateTo(r.rs256)
				relyingParty.AllowedIdentityTokenSigningAlgorithms = []string{"RS256"}
			}

			_, location := r.browse(r.pipeline.TestServer.URL + integration_common.EndSessionEndpoint + "?id_token_hint=" + url.QueryEscape(issued.field("id_token")))
			if location == nil || !strings.HasSuffix(location.Path, wicket.UIConstantsDefaultRoutePathsLogout) {
				t.Fatalf("end session redirected to %v", location)
			}
			if status, _ := r.browse(r.pipeline.TestServer.URL + location.RequestURI()); status != http.StatusOK {
				t.Fatalf("logout page answered %d", status)
			}
			if r.pipeline.LogoutRequest == nil || r.pipeline.LogoutRequest.SignOutIFrameUrl == "" {
				t.Fatal("the logout page offers no callback iframe")
			}
			if status, _ := r.browse(r.pipeline.LogoutRequest.SignOutIFrameUrl); status != http.StatusOK {
				t.Fatalf("callback answered %d", status)
			}

			mu.Lock()
			defer mu.Unlock()
			if !withheld {
				if len(delivered) != 1 || algorithmOf(t, delivered[0]) != "PS256" {
					t.Fatalf("%d logout tokens, want one signed with PS256", len(delivered))
				}
				return
			}
			if len(delivered) != 0 {
				t.Fatalf("%d logout tokens delivered, the first signed with %s; want none", len(delivered), algorithmOf(t, delivered[0]))
			}
			warned := false
			for line := range strings.Lines(r.logs.String()) {
				warned = warned || strings.Contains(line, "level=WARN") && strings.Contains(line, "back-channel logout") && strings.Contains(line, fapiClient)
			}
			if !warned {
				t.Error("nothing warns about the logout token that was not sent")
			}
		})
	}
}

// TestForeignSigningAlgorithmIsWithheldOnce puts an RS256 credential in front
// of a PS256 one. The server signs with the PS256 one and warns once, however
// many anonymous readers ask for discovery.
func TestForeignSigningAlgorithmIsWithheldOnce(t *testing.T) {
	t.Parallel()
	r := newRotationScene(t, rotationOptions{})
	r.first.rotateTo(r.rs256)
	r.second.rotateTo(r.ps256)

	answer, body := r.redeem(r.code("openid api"))
	requireSigned(t, "code", answer, body, "PS256", "id_token", "access_token")
	r.requireAdvertised("PS256")

	var readers sync.WaitGroup
	for range 20 {
		readers.Go(func() {
			response, err := r.client().Get(r.pipeline.TestServer.URL + integration_common.DiscoveryEndpoint)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		})
	}
	readers.Wait()

	lines := r.withheld()
	if len(lines) != 1 {
		t.Fatalf("%d warnings, want 1: %v", len(lines), lines)
	}
	for _, part := range []string{"level=WARN", "algorithm=RS256", "permitted=", "PS256", "ES256"} {
		if !strings.Contains(lines[0], part) {
			t.Errorf("warning %q lacks %q", lines[0], part)
		}
	}
	for _, secret := range []string{rs256KeyId, ps256KeyId, answer.field("id_token"), answer.field("access_token")} {
		if strings.Contains(lines[0], secret) {
			t.Errorf("warning %q contains %q", lines[0], secret)
		}
	}
	for _, token := range []string{answer.field("id_token"), answer.field("access_token")} {
		if strings.Contains(r.logs.String(), token) {
			t.Error("the log contains a token")
		}
	}
}

// TestUnsignedAnswersNeedNoSigningCredential issues a reference token without
// an identity token, which nothing signs.
func TestUnsignedAnswersNeedNoSigningCredential(t *testing.T) {
	t.Parallel()
	r := newRotationScene(t, rotationOptions{client: func(client *storage_models.Client) {
		client.AccessTokenType = wicket.AccessTokenTypeReference
	}})
	r.first.rotateTo(r.rs256)
	answer, body := r.redeem(r.code("api"))
	if answer.status != http.StatusOK || answer.field("access_token") == "" || answer.field("id_token") != "" {
		t.Fatalf("status %d body %s, want a reference token alone", answer.status, body)
	}
}

func TestWithoutTheProfileAnySigningAlgorithmServes(t *testing.T) {
	t.Parallel()
	r := newRotationScene(t, rotationOptions{profileOff: true})
	r.first.rotateTo(r.rs256)
	answer, body := r.redeem(r.code("openid api"))
	requireSigned(t, "code", answer, body, "RS256", "id_token", "access_token")
	r.requireAdvertised("RS256")
	if lines := r.withheld(); len(lines) != 0 {
		t.Fatalf("warnings %v, want none", lines)
	}
}

// TestAlgorithmListsOfClientsAndResources lists RS256 alone, which the profile
// does not sign with, for a client's identity tokens and for an API's access
// tokens, while both credentials are present.
func TestAlgorithmListsOfClientsAndResources(t *testing.T) {
	t.Parallel()
	t.Run("identity tokens of a client", func(t *testing.T) {
		t.Parallel()
		r := newRotationScene(t, rotationOptions{client: func(client *storage_models.Client) {
			client.AllowedIdentityTokenSigningAlgorithms = []string{"RS256"}
		}})
		r.first.rotateTo(r.rs256)
		r.second.rotateTo(r.ps256)
		answer, body := r.redeem(r.code("openid"))
		requireServerError(t, "code", answer, body)
	})
	t.Run("one of the two algorithms of the profile", func(t *testing.T) {
		t.Parallel()
		r := newRotationScene(t, rotationOptions{client: func(client *storage_models.Client) {
			client.AllowedIdentityTokenSigningAlgorithms = []string{"ES256"}
		}})
		es256, err := tokens.NewSigningCredentials(newKey(t).private, tokens.WithAlgorithm("ES256"), tokens.WithKid("z-es256-key"))
		if err != nil {
			t.Fatal(err)
		}
		r.second.rotateTo(es256)
		// The identity token of a redeemed code always has an access token next
		// to it, whose hash it carries.
		answer, body := r.redeem(r.code("openid api"))
		requireSigned(t, "code", answer, body, "ES256", "id_token")
		requireSigned(t, "code", answer, body, "PS256", "access_token")
	})
	t.Run("access tokens of an API", func(t *testing.T) {
		t.Parallel()
		r := newRotationScene(t, rotationOptions{api: func(api *storage_models.ApiResource) {
			api.AllowedAccessTokenSigningAlgorithms = []string{"RS256"}
		}})
		r.first.rotateTo(r.rs256)
		r.second.rotateTo(r.ps256)
		answer, body := r.redeem(r.code("openid api"))
		if answer.status != http.StatusInternalServerError {
			t.Fatalf("the profile cannot sign with RS256, yet the answer is %d %s", answer.status, body)
		}
	})
}
