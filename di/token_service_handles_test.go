// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// fixedHandles answers every handle request with the same handle.
type fixedHandles struct{ handle string }

func (h fixedHandles) Generate() (string, error) { return h.handle, nil }

// hostHandlesProvider resolves the handle generator to the host's and
// everything else from the root.
type hostHandlesProvider struct {
	godi.Provider
	handles services.HandleGenerationService
}

func (p hostHandlesProvider) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[services.HandleGenerationService]() {
		return p.handles
	}
	return p.Provider.GetService(t)
}

// The token service draws reference token handles from the handle generator
// the provider resolves and stores the token under that handle.
func TestTokenServiceDrawsReferenceHandlesFromTheProviderGenerator(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.Freeze()

	provider := hostHandlesProvider{Provider: root, handles: fixedHandles{handle: "stub-handle"}}
	svc := tokenServiceFromProvider(provider)

	token := &storage_models.Token{
		Type:            wicket.TokenTypesAccessToken,
		AccessTokenType: wicket.AccessTokenTypeReference,
		ClientId:        "client-r",
		CreationTime:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Lifetime:        3600,
	}
	handle, err := svc.CreateSecurityToken(context.Background(), token)
	if err != nil {
		t.Fatalf("CreateSecurityToken: %v", err)
	}
	if handle != "stub-handle" {
		t.Fatalf("handle = %q, want %q", handle, "stub-handle")
	}
	stored, err := godi.GetRequired[storage.ReferenceTokenStore](root).GetReferenceToken(context.Background(), "stub-handle")
	if err != nil {
		t.Fatalf("GetReferenceToken: %v", err)
	}
	if stored.ClientId != "client-r" {
		t.Fatalf("stored ClientId = %q, want %q", stored.ClientId, "client-r")
	}
}

// The root and every scope build the token service through
// tokenServiceFromProvider, so both install the container's handle generator.
func TestGeneratedTokenServiceFactoriesUseTokenServiceFromProvider(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "container_gen.go", nil, 0)
	if err != nil {
		t.Fatalf("parse container_gen.go: %v", err)
	}
	found := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "NewTokenService" || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		receiver, ok := star.X.(*ast.Ident)
		if !ok {
			continue
		}
		calls := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if ident, ok := n.(*ast.Ident); ok && ident.Name == "tokenServiceFromProvider" {
				calls = true
			}
			return !calls
		})
		found[receiver.Name] = calls
	}
	for _, receiver := range []string{"Root", "RootScope"} {
		calls, ok := found[receiver]
		if !ok {
			t.Fatalf("(*%s).NewTokenService not found in container_gen.go", receiver)
		}
		if !calls {
			t.Fatalf("(*%s).NewTokenService does not call tokenServiceFromProvider", receiver)
		}
	}
}
