// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/handlers"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestHardeningOptionsAreOffByDefault(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.Freeze()

	if cfg.AsymmetricRequestObjectsRequired() || cfg.ClientCredentialsAuthenticationRequired() {
		t.Fatal("a hardening option is reported declared")
	}
	if cfg.PrivateKeyJwtSigningAlgorithms() != nil {
		t.Fatal("private_key_jwt algorithms reported while the feature is not enabled")
	}
	registered, ok := godi.GetRequired[validators.JwtRequestValidator](root).(*validators_impl.RegisteredKeysRequestObjectValidator)
	if !ok {
		t.Fatalf("request object validator is %T, want no asymmetric decorator", godi.GetRequired[validators.JwtRequestValidator](root))
	}
	if _, ok := registered.Inner().(*validators_impl.JwtRequestValidator); !ok {
		t.Fatalf("registered keys validator wraps %T", registered.Inner())
	}
	if got := heldValidatorType(godi.GetRequired[*handlers.TokenHandler](root), "clientValidator"); strings.Contains(got, "ClientCredentialsAuthentication") {
		t.Fatalf("token handler holds %s", got)
	}
	var nilConfig *ServerConfig
	if nilConfig.AsymmetricRequestObjectsRequired() || nilConfig.ClientCredentialsAuthenticationRequired() || nilConfig.PrivateKeyJwtSigningAlgorithms() != nil {
		t.Fatal("a nil configuration reports a declaration")
	}
}

func TestHardeningOptionsDeclaredAfterTheRootIsBuilt(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.RequireAsymmetricRequestObjects()
	cfg.RequireAsymmetricRequestObjects()
	cfg.RequireClientCredentialsAuthentication()
	cfg.RequireClientCredentialsAuthentication()
	cfg.Freeze()

	if !cfg.AsymmetricRequestObjectsRequired() || !cfg.ClientCredentialsAuthenticationRequired() {
		t.Fatal("a declared hardening option is not reported")
	}
	decorator, ok := godi.GetRequired[validators.JwtRequestValidator](root).(*validators_impl.AsymmetricRequestObjectValidator)
	if !ok {
		t.Fatalf("request object validator is %T, want the asymmetric decorator", godi.GetRequired[validators.JwtRequestValidator](root))
	}
	registered, ok := decorator.Inner().(*validators_impl.RegisteredKeysRequestObjectValidator)
	if !ok {
		t.Fatalf("decorator wraps %T, want the registered keys validator", decorator.Inner())
	}
	if _, ok := registered.Inner().(*validators_impl.JwtRequestValidator); !ok {
		t.Fatalf("registered keys validator wraps %T", registered.Inner())
	}
	if got := heldValidatorType(godi.GetRequired[*handlers.TokenHandler](root), "clientValidator"); got != "*impl.ClientCredentialsAuthenticationValidator" {
		t.Fatalf("token handler holds %s, want the client_credentials wrapper outermost", got)
	}
	// Only the token endpoint is wrapped.
	for name, held := range resolveAuthenticatingHandlers(root) {
		if name != "token" && strings.Contains(held, "ClientCredentialsAuthentication") {
			t.Fatalf("%s handler holds %s", name, held)
		}
	}
}

// hostCIBAValidator stands in for a CIBA request validator a host provides.
type hostCIBAValidator struct{}

func (hostCIBAValidator) Validate(context.Context, url.Values, *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	return nil
}

// hostCIBAProvider resolves the CIBA request validator to the host's and
// everything else from the root.
type hostCIBAProvider struct {
	godi.Provider
	host validators.BackchannelAuthenticationRequestValidator
}

func (p hostCIBAProvider) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[validators.BackchannelAuthenticationRequestValidator]() {
		return p.host
	}
	return p.Provider.GetService(t)
}

func TestAsymmetricRequestObjectsWrapAHostCIBAValidator(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.RequireAsymmetricRequestObjects()
	cfg.Freeze()

	host := &hostCIBAValidator{}
	provider := hostCIBAProvider{Provider: root, host: host}
	if godi.GetRequired[validators.BackchannelAuthenticationRequestValidator](provider) != host {
		t.Fatal("the provider does not yield the host validator")
	}
	handler := newBackchannelAuthenticationHandlerFromProvider(provider)
	if got := heldValidatorType(handler, "requestValidator"); got != "*impl.BackchannelAuthenticationRequestObjectValidator" {
		t.Fatalf("CIBA handler holds %s, want the request object decorator", got)
	}
	held := reflect.ValueOf(handler).Elem().FieldByName("requestValidator")
	decorator := reflect.NewAt(held.Type(), held.Addr().UnsafePointer()).Elem().Interface().(*validators_impl.BackchannelAuthenticationRequestObjectValidator)
	if decorator.Inner() != host {
		t.Fatalf("decorator wraps %T, want the host validator", decorator.Inner())
	}

	// The default assembly is wrapped the same way.
	if got := heldValidatorType(godi.GetRequired[*handlers.BackchannelAuthenticationHandler](root), "requestValidator"); got != "*impl.BackchannelAuthenticationRequestObjectValidator" {
		t.Fatalf("default CIBA handler holds %s", got)
	}
}

func TestHardeningOptionsPanicAfterFreeze(t *testing.T) {
	cases := map[string]func(*ServerConfig){
		"RequireAsymmetricRequestObjects":        (*ServerConfig).RequireAsymmetricRequestObjects,
		"RequireClientCredentialsAuthentication": (*ServerConfig).RequireClientCredentialsAuthentication,
	}
	for name, declare := range cases {
		t.Run(name, func(t *testing.T) {
			_, cfg := newAssertionRoot(t)
			cfg.Freeze()
			text := panicText(t, func() { declare(cfg) })
			if !strings.Contains(text, name) || !strings.Contains(text, "after Freeze") {
				t.Fatalf("panic text %q", text)
			}
		})
	}
}

func TestPrivateKeyJwtSigningAlgorithmsAreCopies(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.EnablePrivateKeyJwt(clientassertion.Options{SigningAlgorithms: []string{"ES256", "PS256"}})
	got := cfg.PrivateKeyJwtSigningAlgorithms()
	if !slices.Equal(got, []string{"ES256", "PS256"}) {
		t.Fatalf("algorithms = %v", got)
	}
	got[0] = "HS256"
	if cfg.PrivateKeyJwtSigningAlgorithms()[0] != "ES256" {
		t.Fatal("the returned list aliases the declaration")
	}

	_, defaults := newAssertionRoot(t)
	defaults.EnablePrivateKeyJwt(clientassertion.Options{})
	if !slices.Equal(defaults.PrivateKeyJwtSigningAlgorithms(), clientassertion.DefaultOptions().SigningAlgorithms) {
		t.Fatalf("algorithms = %v, want the defaults", defaults.PrivateKeyJwtSigningAlgorithms())
	}
	var features any = defaults
	if _, ok := features.(validators_impl.ClientAssertionAlgorithmFeature); !ok {
		t.Fatal("ServerConfig does not report its private_key_jwt algorithms to client configuration validation")
	}
}
