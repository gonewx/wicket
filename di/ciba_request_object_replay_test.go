// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientcert"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// cibaDecorator returns the CIBA request object decorator the CIBA handler
// of root holds.
func cibaDecorator(t *testing.T, root *Root) *validators_impl.BackchannelAuthenticationRequestObjectValidator {
	t.Helper()
	handler := godi.GetRequired[*handlers.BackchannelAuthenticationHandler](root)
	held := reflect.ValueOf(handler).Elem().FieldByName("requestValidator")
	decorator, ok := reflect.NewAt(held.Type(), held.Addr().UnsafePointer()).Elem().Interface().(*validators_impl.BackchannelAuthenticationRequestObjectValidator)
	if !ok {
		t.Fatalf("CIBA handler holds %s, want the request object decorator", heldValidatorType(handler, "requestValidator"))
	}
	return decorator
}

func TestCIBARequestObjectReplayProfileWithoutRegistrySource(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	cfg.SetPushedAuthorizationDataProtectionProvider(flippingProtector{})
	cfg.EnableHighSecurityProfile()
	cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
	cfg.EnableClientCertificateAuthentication(clientcert.Options{})

	text := panicText(t, cfg.Freeze)
	for _, want := range []string{cibaRequestObjectFeatureName, "AllowInMemoryReplayRegistryFallback"} {
		if !strings.Contains(text, want) {
			t.Fatalf("panic text %q lacks %q", text, want)
		}
	}
}

func TestCIBARequestObjectReplayProfileWithFallback(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	cfg.SetPushedAuthorizationDataProtectionProvider(flippingProtector{})
	cfg.EnableHighSecurityProfile()
	cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
	cfg.EnableClientCertificateAuthentication(clientcert.Options{})
	cfg.AllowInMemoryReplayRegistryFallback()
	cfg.Freeze()

	if !cfg.replayDependentFeatureEnabled(cibaRequestObjectFeatureName) {
		t.Fatal("CIBA request object replay check not recorded under the profile")
	}
	if cibaDecorator(t, root).ReplayRegistry() == nil {
		t.Fatal("decorator holds no registry under the profile")
	}
}

func TestCIBARequestObjectReplayDeclaredWithFallback(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.RequireAsymmetricRequestObjects()
	cfg.AllowInMemoryReplayRegistryFallback()
	cfg.Freeze()

	if !cfg.replayDependentFeatureEnabled(cibaRequestObjectFeatureName) {
		t.Fatal("CIBA request object replay check not recorded")
	}
	if cfg.replayDependentFeatureEnabled(privateKeyJwtFeatureName) || cfg.replayDependentFeatureEnabled(dpopFeatureName) {
		t.Fatal("another replay dependent feature is recorded")
	}
	registry := cibaDecorator(t, root).ReplayRegistry()
	if registry == nil {
		t.Fatal("decorator holds no registry")
	}
	// The lazy registry materializes the in-memory fallback although only
	// the CIBA check depends on it, and refuses a key offered twice.
	key, err := replay.Key(replay.PurposeCIBARequestObject(), "client", "jti")
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Minute)
	if err := registry.Register(context.Background(), key, until); err != nil {
		t.Fatalf("first registration: %v", err)
	}
	if err := registry.Register(context.Background(), key, until); !errors.Is(err, replay.ErrDuplicateHandle) {
		t.Fatalf("second registration: %v, want ErrDuplicateHandle", err)
	}
}

func TestCIBARequestObjectReplayDeclaredWithInjectedRegistry(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.RequireAsymmetricRequestObjects()
	cfg.SetReplayRegistry(replay.NewMemoryRegistry())
	cfg.Freeze()

	if !cfg.replayDependentFeatureEnabled(cibaRequestObjectFeatureName) || cibaDecorator(t, root).ReplayRegistry() == nil {
		t.Fatal("injected registry not handed to the decorator")
	}
}

func TestCIBARequestObjectReplayDeclaredWithoutRegistrySource(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.RequireAsymmetricRequestObjects()
	cfg.Freeze()

	if cfg.replayDependentFeatureEnabled(cibaRequestObjectFeatureName) {
		t.Fatal("CIBA request object replay check recorded without a registry source")
	}
	if cibaDecorator(t, root).ReplayRegistry() != nil {
		t.Fatal("decorator holds a registry without a registry source")
	}
}

func TestCIBARequestObjectReplayNotDeclared(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.SetReplayRegistry(replay.NewMemoryRegistry())
	cfg.AllowInMemoryReplayRegistryFallback()
	cfg.Freeze()

	if cfg.replayDependentFeatureEnabled(cibaRequestObjectFeatureName) {
		t.Fatal("CIBA request object replay check recorded without asymmetric request objects")
	}
}

// registryOutage is the error failingRegistry returns, so that the logged
// error type names the injected registry.
type registryOutage struct{}

func (*registryOutage) Error() string { return "registry outage" }

// failingRegistry fails every call.
type failingRegistry struct{}

func (failingRegistry) Register(context.Context, string, time.Time) error {
	return &registryOutage{}
}

func (failingRegistry) RemoveExpired(context.Context, time.Time) (int, error) {
	return 0, &registryOutage{}
}

// cibaSignedRequestObject signs claims with key under RS256 and kid.
func cibaSignedRequestObject(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	segment := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	input := segment(map[string]any{"alg": "RS256", "kid": kid}) + "." + segment(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// cibaPublicKeySecret is the public JWK of key as a client secret.
func cibaPublicKeySecret(t *testing.T, key *rsa.PrivateKey, kid string) *storage_models.Secret {
	t.Helper()
	imported, err := jwk.Import(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := jwk.PublicKeyOf(imported)
	if err != nil {
		t.Fatal(err)
	}
	if err := public.Set(jwk.KeyIDKey, kid); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	secret := storage_models.NewSecret()
	secret.Type = wicket.SecretTypesJsonWebKey
	secret.Value = string(raw)
	return secret
}

func TestCIBARequestObjectReplayFailureLoggedToContainerLogger(t *testing.T) {
	const (
		issuer   = "https://issuer.example"
		clientID = "ciba-replay-client"
		kid      = "rsa"
	)
	root, cfg := newAssertionRoot(t)
	cfg.RequireAsymmetricRequestObjects()
	cfg.SetReplayRegistry(failingRegistry{})
	godi.GetRequired[*config_options.WicketOptions](root).IssuerUri = issuer
	cfg.Freeze()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	client := storage_models.NewClient()
	client.ClientId = clientID
	client.RequireClientSecret = false
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesBackchannelAuthentication); err != nil {
		t.Fatal(err)
	}
	client.AllowedScopes = []string{wicket.StandardScopesOpenId, "api"}
	client.ClientSecrets = []*storage_models.Secret{cibaPublicKeySecret(t, key, kid)}
	client.BackchannelAuthenticationRequestSigningAlgorithm = "RS256"

	now := time.Now()
	requestObject := cibaSignedRequestObject(t, key, kid, map[string]any{
		"iss":        clientID,
		"aud":        issuer,
		"exp":        now.Add(time.Minute).Unix(),
		"iat":        now.Unix(),
		"nbf":        now.Add(-time.Second).Unix(),
		"jti":        "jti-1",
		"scope":      "openid api",
		"login_hint": "alice",
	})
	values := url.Values{}
	values.Set(wicket.BackchannelAuthenticationRequestRequest, requestObject)

	decorator := cibaDecorator(t, root)
	// Set only after assembly: a wiring that snapshots cfg.Logger() would miss it.
	logger, out := bufferLogger(slog.LevelDebug)
	cfg.SetLogger(logger)
	result := decorator.Validate(context.Background(), values, client)
	if result == nil || !errors.Is(result.Error, validators.ErrRequestObjectReplayUnavailable) {
		t.Fatalf("result = %+v, want ErrRequestObjectReplayUnavailable", result)
	}
	logged := out.String()
	for _, want := range []string{
		"level=ERROR",
		"CIBA request object could not be registered",
		"client_id=" + clientID,
		fmt.Sprintf("error_type=%T", &registryOutage{}),
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("container logger output %q lacks %q", logged, want)
		}
	}
}
