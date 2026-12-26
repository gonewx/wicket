// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/internal/signing"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

// switchingSigningStore answers with the credential it currently holds.
type switchingSigningStore struct{ credential *tokens.SigningCredentials }

func (s *switchingSigningStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	return s.credential, nil
}

// TestProfileBindsAServiceResolvedBeforeIt resolves the key material service
// from the root and a scope, then enables the profile, then rotates.
func TestProfileBindsAServiceResolvedBeforeIt(t *testing.T) {
	t.Parallel()
	root, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	config := root.ServerConfig()
	logger, out := bufferLogger(slog.LevelDebug)
	config.SetLogger(logger)
	store := &switchingSigningStore{credential: signingCredentialOf("PS256")}
	config.SetSigningCredentialStores([]storage.SigningCredentialStore{store})
	scope := root.CreateScope()
	t.Cleanup(func() { _ = scope.Close() })
	resolved := []services.KeyMaterialService{
		godi.GetRequired[services.KeyMaterialService](root),
		godi.GetRequired[services.KeyMaterialService](scope),
	}

	config.EnableHighSecurityProfile()
	for _, service := range resolved {
		if credential, err := service.GetSigningCredentials(context.Background(), nil); err != nil || credential.Algorithm != "PS256" {
			t.Fatalf("PS256: %v, %v", credential, err)
		}
	}
	store.credential = signingCredentialOf("RS256")
	for _, service := range resolved {
		if credential, err := service.GetSigningCredentials(context.Background(), nil); err == nil {
			t.Errorf("a credential with the algorithm %s is handed out", credential.Algorithm)
		}
		if credentials, err := service.GetAllSigningCredentials(context.Background()); err != nil || len(credentials) != 0 {
			t.Errorf("%d credentials, %v; want none", len(credentials), err)
		}
	}
	// Every service of a server shares the record of what was reported.
	if n := strings.Count(out.String(), "signing credential withheld"); n != 1 {
		t.Errorf("%d warnings, want 1: %s", n, out)
	}
	store.credential = signingCredentialOf("RS384")
	if _, err := resolved[0].GetSigningCredentials(context.Background(), nil); err == nil {
		t.Error("an RS384 credential is handed out")
	}
	if n := strings.Count(out.String(), "signing credential withheld"); n != 2 {
		t.Errorf("%d warnings after another algorithm, want 2: %s", n, out)
	}
}

// The parts of an endpoint get a service each. They still have to sign with one
// credential, and not with that of another server.
func TestServicesOfOneServerShareTheCredentialOfARequest(t *testing.T) {
	t.Parallel()
	ctx := signing.ForRequest(context.Background())
	for _, kid := range []string{"one", "another"} {
		root, err := NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		store := &switchingSigningStore{credential: &tokens.SigningCredentials{Algorithm: "RS256", Kid: kid}}
		root.ServerConfig().SetSigningCredentialStores([]storage.SigningCredentialStore{store})
		scope := root.CreateScope()
		t.Cleanup(func() { _ = scope.Close() })
		for i, service := range []services.KeyMaterialService{
			godi.GetRequired[services.KeyMaterialService](scope), godi.GetRequired[services.KeyMaterialService](scope), godi.GetRequired[services.KeyMaterialService](root),
		} {
			credential, err := service.GetSigningCredentials(ctx, nil)
			if err != nil || credential.Kid != kid {
				t.Errorf("service %d of server %s: %v, %v", i, kid, credential, err)
			}
			store.credential = &tokens.SigningCredentials{Algorithm: "RS256", Kid: kid + " later"}
		}
	}
}
