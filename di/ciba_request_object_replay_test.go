// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/clientcert"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	storage_memory "github.com/gonewx/wicket/storage/memory"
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
