// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// declaredErrors returns the texts of the errors package wicket declares under
// names with prefix.
func declaredErrors(t *testing.T, prefix string) []string {
	t.Helper()
	files, err := filepath.Glob("../*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("sources of package wicket: %v, %v", files, err)
	}
	var texts []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			spec, ok := node.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, declared := range spec.Names {
				if !strings.HasPrefix(declared.Name, prefix) {
					continue
				}
				var text string
				if i < len(spec.Values) {
					if call, ok := spec.Values[i].(*ast.CallExpr); ok && len(call.Args) == 1 {
						if literal, ok := call.Args[0].(*ast.BasicLit); ok {
							text, _ = strconv.Unquote(literal.Value)
						}
					}
				}
				if text == "" {
					t.Fatalf("%s: %s is not declared as errors.New of a text", name, declared.Name)
				}
				texts = append(texts, text)
			}
			return true
		})
	}
	slices.Sort(texts)
	return texts
}

// A host may use every protocol error package wicket declares.
func TestProtocolErrorsAreComplete(t *testing.T) {
	for prefix, tc := range map[string]struct {
		known []error
		other error
	}{
		"TokenErrors":     {tokenErrors, wicket.TokenErrorsInvalidRequest},
		"AuthorizeErrors": {authorizeErrors, wicket.AuthorizeErrorsInvalidRequest},
	} {
		var texts []string
		for _, known := range tc.known {
			texts = append(texts, known.Error())
			logs := &bytes.Buffer{}
			for _, err := range []error{known, fmt.Errorf("detail: %w", known), errors.Join(errors.New("detail"), known)} {
				if got := protocolError(err, tc.known, tc.other, "validator", slog.New(slog.NewTextHandler(logs, nil))); got != known {
					t.Errorf("%s: %q answered as %q", prefix, err, got)
				}
			}
			if logs.Len() > 0 {
				t.Errorf("%s: %s logged as unknown: %s", prefix, known, logs)
			}
		}
		slices.Sort(texts)
		if declared := declaredErrors(t, prefix); !slices.Equal(texts, declared) {
			t.Errorf("%s: known %v, declared %v", prefix, texts, declared)
		}
		if got := protocolError(errors.New("detail"), tc.known, tc.other, "validator", slog.New(slog.DiscardHandler)); got != tc.other {
			t.Errorf("%s: another error answered as %q", prefix, got)
		}
	}
}
