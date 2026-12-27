// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/tokens"
)

// The guide shows the code of resource_server_example_test.go, which the tests
// below run.
func TestGuideShowsTheTestedResourceServer(t *testing.T) {
	t.Parallel()
	guide, err := os.ReadFile("../docs/external-providers-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("resource_server_example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(guide), "\n## JWT Bearer\n")
	if !found {
		t.Fatal("the guide has no section about JWT bearer")
	}
	_, section, found = strings.Cut(section, "\n### 集成示例\n")
	if !found {
		t.Fatal("the section about JWT bearer has no example")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	var shown []string
	for _, block := range regexp.MustCompile("(?s)```go\n(.*?)```").FindAllStringSubmatch(section, -1) {
		shown = append(shown, block[1])
	}
	_, tested, _ := strings.Cut(string(example), "package di_test\n\n")
	if got := strings.Join(shown, "\n"); got != tested {
		t.Errorf("the guide shows\n%s\nwant the code of resource_server_example_test.go\n%s", got, tested)
	}
}

func serveApi(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	api := httptest.NewServer(handler)
	t.Cleanup(api.Close)
	return api
}

func TestExampleResourceServer(t *testing.T) {
	t.Parallel()
	issuer := startKeyFlowServer(t, withKeys(keymgmt.NewMemoryRecordStore(), dataProtectionKeyOf(1), nil))
	accessToken := issuer.issue()
	location, _ := issuer.discovery()["jwks_uri"].(string)
	keys, err := issuerKeys(t.Context(), location)
	if err != nil {
		t.Fatal(err)
	}
	served := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	logger := slog.New(slog.DiscardHandler)
	api := serveApi(t, requireBearer(bearerOptions(keyFlowIssuer, "api-resource", keys), logger, served))
	otherApi := serveApi(t, requireBearer(bearerOptions(keyFlowIssuer, "orders", keys), logger, served))
	unconfigured := serveApi(t, requireBearer(godi.GetRequired[optspkg.OptionsMonitor[*jwt.Options]](issuer.root), logger, served))
	for name, tc := range map[string]struct {
		api       *httptest.Server
		token     string
		status    int
		challenge string
	}{
		"access token":             {api, accessToken, http.StatusNoContent, ""},
		"no token":                 {api, "", http.StatusUnauthorized, "Bearer"},
		"introspection response":   {api, issuer.signedIntrospection(accessToken), http.StatusUnauthorized, `Bearer error="invalid_token", error_description="The token type is not accepted"`},
		"another API":              {otherApi, accessToken, http.StatusUnauthorized, `Bearer error="invalid_token", error_description="The token audience is invalid"`},
		"options of the container": {unconfigured, accessToken, http.StatusUnauthorized, ""},
	} {
		if status, challenge := callApi(t, tc.api, tc.token); status != tc.status || challenge != tc.challenge {
			t.Errorf("%s: %d %q, want %d %q", name, status, challenge, tc.status, tc.challenge)
		}
	}
}

func TestExampleInTheProcessOfTheServer(t *testing.T) {
	t.Parallel()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := tokens.NewSigningCredentials(private, tokens.WithAlgorithm("ES256"), tokens.WithKid("own"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ownKeys(private.Public(), "own", jwa.ES256())
	if err != nil {
		t.Fatal(err)
	}
	server := startKeyFlowServer(t, func(cfg *di.ServerConfig, _ *config_options.WicketOptions) {
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(credential)})
		cfg.SetValidationKeysStores([]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
			{Key: &private.PublicKey, SigningAlgorithm: "ES256", KeyId: "own"},
		})})
		useBearerOptions(cfg, bearerOptions(keyFlowIssuer, "api-resource", keys))
	})
	accessToken := server.issue()

	authenticate := func(token string) *auth.Result {
		scope := server.root.CreateScope()
		defer scope.Close()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		handler := godi.GetRequiredKeyed[auth.Handler](scope, wicket.JwtBearerAuthenticationScheme)
		if err := handler.Initialize(request, httptest.NewRecorder(), auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")); err != nil {
			t.Fatal(err)
		}
		result, err := handler.Authenticate()
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := authenticate(accessToken); !result.Succeeded() {
		t.Errorf("the token of the server is refused: %v", result.Failure)
	}
	if authenticate("").Succeeded() {
		t.Error("a request without a token is accepted")
	}
	if authenticate(server.signedIntrospection(accessToken)).Succeeded() {
		t.Error("an introspection response is accepted")
	}
}

type keyDownload func(*http.Request) (*http.Response, error)

func (f keyDownload) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// downloadKeysWith answers the downloads of key sets with f until the test
// ends. The client is shared by the process, so a test that calls it must not
// be parallel.
func downloadKeysWith(t *testing.T, f keyDownload) {
	t.Helper()
	jwk.Configure(jwk.WithHTTPClient(jwk.WrapHTTPClientDefaults(&http.Client{Transport: f})))
	t.Cleanup(func() { jwk.Configure(jwk.WithHTTPClient(jwk.DefaultHTTPClient())) })
}

func TestExampleGivesUpOnAnUnreachableIssuer(t *testing.T) {
	for name, answer := range map[string]keyDownload{
		"no answer": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"connection refused": func(*http.Request) (*http.Response, error) {
			return nil, syscall.ECONNREFUSED
		},
	} {
		t.Run(name, func(t *testing.T) {
			downloadKeysWith(t, answer)
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				if _, err := issuerKeys(t.Context(), "https://issuer.example/keys"); err == nil {
					t.Error("keys of an issuer that cannot be reached")
				}
				if waited := time.Since(started); waited != 10*time.Second {
					t.Errorf("waited %v, want 10s", waited)
				}
			})
		})
	}
}

// The limit of the first download does not end the refreshing.
func TestExampleKeepsKeysCurrent(t *testing.T) {
	var published atomic.Pointer[jwk.Set]
	publish := func(keyID string) {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := ownKeys(private.Public(), keyID, jwa.ES256())
		if err != nil {
			t.Fatal(err)
		}
		published.Store(&keys)
	}
	downloadKeysWith(t, func(r *http.Request) (*http.Response, error) {
		body, err := json.Marshal(*published.Load())
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, err
	})
	synctest.Test(t, func(t *testing.T) {
		publish("first")
		ctx, stop := context.WithCancel(t.Context())
		keys, err := issuerKeys(ctx, "https://issuer.example/keys")
		if err != nil {
			t.Fatal(err)
		}
		holds := func(keyID string) bool {
			_, found := keys.LookupKeyID(keyID)
			return found
		}
		if !holds("first") {
			t.Fatal("the published key is missing")
		}
		publish("second")
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if !holds("second") || holds("first") {
			t.Error("the keys were not refreshed after the limit of the first download")
		}
		stop()
		publish("third")
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if holds("third") {
			t.Error("the keys are refreshed after the context ended")
		}
	})
}
