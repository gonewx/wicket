// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package apigate

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type goExample struct {
	place string
	code  string
}

// goExamples returns the go code blocks of a Markdown file, unindented.
func goExamples(t *testing.T, path string) []goExample {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(moduleRoot, path))
	if err != nil {
		t.Fatal(err)
	}
	var (
		examples []goExample
		current  *goExample
		indent   string
	)
	for i, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		switch {
		case current == nil && strings.HasPrefix(trimmed, "```go"):
			indent = line[:len(line)-len(trimmed)]
			current = &goExample{place: fmt.Sprintf("%s:%d", path, i+1)}
		case current != nil && strings.HasPrefix(trimmed, "```"):
			examples = append(examples, *current)
			current = nil
		case current != nil:
			current.code += strings.TrimPrefix(line, indent) + "\n"
		}
	}
	return examples
}

var importBlock = regexp.MustCompile(`(?s)^import \(.*?\n\)\n`)

// parseExample parses a block as a file, as declarations, as statements (after
// an import block, if any) or as interface methods.
func parseExample(code string) (*ast.File, error) {
	var first error
	for _, source := range []string{
		code,
		"package p\n" + code,
		"package p\n" + importBlock.FindString(code) + "func _() {\n" + importBlock.ReplaceAllString(code, "") + "\n}",
		"package p\ntype _ interface {\n" + code + "\n}",
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "", source, parser.SkipObjectResolution)
		if err == nil {
			return file, nil
		}
		if strings.Contains(source, "func _()") {
			first = err
		}
	}
	return nil, first
}

// packageAliases are the names the documentation imports packages under where
// they differ from the package name.
var packageAliases = map[string]string{
	"authcore":       "auth/core",
	"authcookies":    "auth/cookies",
	"config_options": "config/options",
	"optspkg":        "di/options",
	"storage_memory": "storage/memory",
	"storage_models": "storage/models",
}

// TestDocumentedExamplesNameAnExistingApi checks every Go example of the
// README and the guides: it parses, every pkg.Name of a module package exists,
// and every method called on cfg and root is one of the server configuration
// and the root container.
func TestDocumentedExamplesNameAnExistingApi(t *testing.T) {
	module := requireModule(t)
	packages := map[string][]*types.Package{}
	for _, p := range module.packages {
		if shipsWithLibrary(p.path) && !strings.Contains(p.path, "/internal/") {
			packages[p.types.Name()] = append(packages[p.types.Name()], p.types)
		}
	}
	for alias, path := range packageAliases {
		packages[alias] = []*types.Package{module.byPath[modulePath+"/"+path].types}
	}
	// options and client also name variables in the guides.
	delete(packages, "options")
	delete(packages, "client")
	composition := module.byPath[modulePath+"/di"].types
	methods := func(name string) *types.MethodSet {
		return types.NewMethodSet(types.NewPointer(composition.Scope().Lookup(name).Type()))
	}
	receivers := map[string]*types.MethodSet{"cfg": methods("ServerConfig"), "root": methods("Root")}

	documents, err := filepath.Glob(filepath.Join(moduleRoot, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"README.md"}
	for _, document := range documents {
		paths = append(paths, filepath.Join("docs", filepath.Base(document)))
	}
	checked := 0
	for _, path := range paths {
		for _, example := range goExamples(t, path) {
			file, err := parseExample(example.code)
			if err != nil {
				t.Errorf("%s: the example does not parse: %v", example.place, err)
				continue
			}
			checked++
			ast.Inspect(file, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
						if receiver, ok := selector.X.(*ast.Ident); ok {
							if set := receivers[receiver.Name]; set != nil && set.Lookup(nil, selector.Sel.Name) == nil {
								t.Errorf("%s: %s has no method %s", example.place, receiver.Name, selector.Sel.Name)
							}
							if receiver.Name == "di" && selector.Sel.Name == "NewServerConfig" {
								t.Errorf("%s: di.NewServerConfig() is not the configuration of a root; use root.ServerConfig()", example.place)
							}
						}
					}
				}
				selector, ok := node.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				qualifier, ok := selector.X.(*ast.Ident)
				if !ok || !token.IsExported(selector.Sel.Name) || packages[qualifier.Name] == nil {
					return true
				}
				for _, p := range packages[qualifier.Name] {
					if p.Scope().Lookup(selector.Sel.Name) != nil {
						return true
					}
				}
				t.Errorf("%s: %s.%s does not exist", example.place, qualifier.Name, selector.Sel.Name)
				return true
			})
		}
	}
	if checked < 50 {
		t.Errorf("only %d examples checked; the block detection is broken", checked)
	}
}

// TestReadmeQuickstartIsTheTestedExample keeps the code of the README equal
// to that of examples/quickstart, which has an end-to-end test.
func TestReadmeQuickstartIsTheTestedExample(t *testing.T) {
	source, err := os.ReadFile(filepath.Join(moduleRoot, "examples", "quickstart", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	examples := goExamples(t, "README.md")
	if len(examples) != 1 {
		t.Fatalf("README.md has %d Go examples, want 1", len(examples))
	}
	if !strings.Contains(string(source), examples[0].code) {
		t.Error("the README example is no verbatim part of examples/quickstart/main.go")
	}
}

// TestQuickstartUsesOnlyThePublicApi keeps test helpers out of the example.
func TestQuickstartUsesOnlyThePublicApi(t *testing.T) {
	p := requireModule(t).byPath[modulePath+"/examples/quickstart"]
	if p == nil {
		t.Fatal("examples/quickstart does not exist")
	}
	for _, imported := range p.types.Imports() {
		if path := imported.Path(); strings.HasPrefix(path, modulePath) && (!shipsWithLibrary(path) || strings.Contains(path, "/internal/")) {
			t.Errorf("examples/quickstart imports %s", path)
		}
	}
}
