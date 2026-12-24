// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package apigate checks what the module offers its hosts: that options are
// read by product code and that the documented Go examples name an API that
// exists.
package apigate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const modulePath = "github.com/gonewx/wicket"

type modulePackage struct {
	path  string
	files []*ast.File
	types *types.Package
	info  *types.Info
}

type sourceModule struct {
	fset     *token.FileSet
	packages []*modulePackage
	byPath   map[string]*modulePackage
}

type listedPackage struct {
	ImportPath string
	Dir        string
	Export     string
	GoFiles    []string
	Module     *struct{ Path string }
}

type importerFunc func(string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// loadModule type-checks the non-test files of the module packages from
// source, dependencies first, so that a field is one object everywhere. The
// test and tests trees are left out: they are no product code, and tests there
// create and remove packages while this one runs.
var loadModule = sync.OnceValues(func() (*sourceModule, error) {
	directories, err := os.ReadDir(moduleRoot)
	if err != nil {
		return nil, err
	}
	arguments := []string{"list", "-deps", "-export", "-json=ImportPath,Dir,Export,GoFiles,Module", "."}
	for _, directory := range directories {
		name := directory.Name()
		if directory.IsDir() && name != "test" && name != "tests" && name != "docs" && name[0] != '.' && name[0] != '_' {
			arguments = append(arguments, "./"+name+"/...")
		}
	}
	command := exec.Command("go", arguments...)
	command.Dir = moduleRoot
	command.Env = append(os.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, stderr.String())
	}
	module := &sourceModule{fset: token.NewFileSet(), byPath: map[string]*modulePackage{}}
	exports := map[string]string{}
	external := importer.ForCompiler(module.fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	resolve := importerFunc(func(path string) (*types.Package, error) {
		if p := module.byPath[path]; p != nil {
			return p.types, nil
		}
		return external.Import(path)
	})
	decoder := json.NewDecoder(bytes.NewReader(output))
	for {
		var listed listedPackage
		if err := decoder.Decode(&listed); errors.Is(err, io.EOF) {
			return module, nil
		} else if err != nil {
			return nil, err
		}
		exports[listed.ImportPath] = listed.Export
		if listed.Module == nil || listed.Module.Path != modulePath {
			continue
		}
		p := &modulePackage{path: listed.ImportPath, info: &types.Info{Selections: map[*ast.SelectorExpr]*types.Selection{}, Uses: map[*ast.Ident]types.Object{}}}
		for _, name := range listed.GoFiles {
			file, err := parser.ParseFile(module.fset, filepath.Join(listed.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			p.files = append(p.files, file)
		}
		config := types.Config{Importer: resolve}
		if p.types, err = config.Check(listed.ImportPath, module.fset, p.files, p.info); err != nil {
			return nil, err
		}
		module.byPath[p.path] = p
		module.packages = append(module.packages, p)
	}
})

const moduleRoot = "../.."

func requireModule(t *testing.T) *sourceModule {
	t.Helper()
	module, err := loadModule()
	if err != nil {
		t.Fatal(err)
	}
	return module
}

// shipsWithLibrary reports whether a package is product code rather than a
// test host, an example or a conformance suite.
func shipsWithLibrary(path string) bool {
	relative := strings.TrimPrefix(strings.TrimPrefix(path, modulePath), "/")
	for _, prefix := range []string{"test/", "tests/", "examples/"} {
		if strings.HasPrefix(relative+"/", prefix) {
			return false
		}
	}
	return !strings.HasSuffix(relative, "test") && !strings.HasSuffix(relative, "/mock")
}
