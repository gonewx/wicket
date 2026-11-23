// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package e2e_test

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
	"sort"
	"strings"
	"testing"
)

// The slog container gate keeps validator results, validation contexts and
// authorization codes away from log/slog. slog.LogValuer only takes effect
// when the model value itself is the attribute; such a container handed to
// slog is written out through reflection or json.Marshal as it is, together
// with the request, client and credentials it holds.
//
// Scope: every directory holding a repository .go file (scratch packages
// excluded) is loaded with go list under the default build tags, and only the
// non-test GoFiles of each package are checked. _test.go files and files
// behind the integration build tag are out of scope. A directory whose Go
// files are all _test.go files excluded by build tags (the integration test
// directories) has nothing in scope; any other load error fails the gate.
//
// Rule: a call whose callee resolves to a function or method of log/slog is
// reported when one of its arguments reaches a forbidden type once pointer,
// slice and array elements and map keys and values are peeled off. A
// forbidden type is a named struct type declared in validators/models or
// validators/contexts, or storage/models.AuthorizationCode itself. slog calls
// LogValue on the argument value only, so an argument is exempt only when its
// own static type implements slog.LogValuer; a slice, map or pointer to
// pointer of a LogValuer model is still reported. Arguments of interface type
// (error, any) are not judged, and a host struct that embeds a forbidden type
// is not looked into. Calls through function values or method values, host
// wrappers taking any, type parameter arguments, named slice or map types
// declared outside the forbidden packages and fmt formatting into the message
// are not seen either. go list runs for the host GOOS and GOARCH, so files
// excluded by platform build constraints are not checked.

const (
	slogPackagePath          = "log/slog"
	slogGateModulePath       = "github.com/gonewx/wicket"
	slogGateValidatorModels  = slogGateModulePath + "/validators/models"
	slogGateValidatorContext = slogGateModulePath + "/validators/contexts"
	slogGateStorageModels    = slogGateModulePath + "/storage/models"
)

// slogContainerViolation is one call handing a container to log/slog.
type slogContainerViolation struct {
	Pos      token.Position
	Function string
	ArgType  string
}

func (v slogContainerViolation) String() string {
	return fmt.Sprintf("%s:%d:%d: %s(%s)", v.Pos.Filename, v.Pos.Line, v.Pos.Column, v.Function, v.ArgType)
}

// findSlogContainerArguments reports every log/slog call in files with an
// argument of a forbidden container type. info must carry Types and Uses.
func findSlogContainerArguments(fset *token.FileSet, files []*ast.File, info *types.Info) []slogContainerViolation {
	var violations []slogContainerViolation
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn := slogCallee(call, info)
			if fn == nil {
				return true
			}
			logValuer, _ := fn.Pkg().Scope().Lookup("LogValuer").Type().Underlying().(*types.Interface)
			for _, arg := range call.Args {
				argType := info.TypeOf(arg)
				if argType == nil || !isSlogContainerType(argType, logValuer) {
					continue
				}
				violations = append(violations, slogContainerViolation{
					Pos:      fset.Position(arg.Pos()),
					Function: fn.FullName(),
					ArgType:  types.TypeString(argType, nil),
				})
			}
			return true
		})
	}
	return violations
}

// slogCallee returns the log/slog function or method call invokes, or nil.
func slogCallee(call *ast.CallExpr, info *types.Info) *types.Func {
	var ident *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		ident = fun
	case *ast.SelectorExpr:
		ident = fun.Sel
	default:
		return nil
	}
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != slogPackagePath {
		return nil
	}
	return fn
}

// isSlogContainerType reports whether an argument of static type t hands a
// forbidden container to slog. slog calls LogValue on the argument value
// only, so an argument is exempt only when its own static type implements
// slog.LogValuer; wrapped values are written out through reflection.
func isSlogContainerType(t types.Type, logValuer *types.Interface) bool {
	if logValuer != nil && types.Implements(t, logValuer) {
		return false
	}
	return holdsForbiddenType(t)
}

// holdsForbiddenType peels pointer, slice and array elements and map keys
// and values, and reports whether a forbidden type is reached.
func holdsForbiddenType(t types.Type) bool {
	switch wrapper := types.Unalias(t).(type) {
	case *types.Pointer:
		return holdsForbiddenType(wrapper.Elem())
	case *types.Slice:
		return holdsForbiddenType(wrapper.Elem())
	case *types.Array:
		return holdsForbiddenType(wrapper.Elem())
	case *types.Map:
		return holdsForbiddenType(wrapper.Key()) || holdsForbiddenType(wrapper.Elem())
	case *types.Named:
		if _, isStruct := wrapper.Underlying().(*types.Struct); !isStruct {
			return false
		}
		obj := wrapper.Obj()
		if obj.Pkg() == nil {
			return false
		}
		switch path := obj.Pkg().Path(); {
		case path == slogGateValidatorModels, path == slogGateValidatorContext:
			return true
		case path == slogGateStorageModels && obj.Name() == "AuthorizationCode":
			return true
		}
	}
	return false
}

// goListPackage is the part of go list -json output the gate reads.
type goListPackage struct {
	ImportPath     string
	Dir            string
	Export         string
	GoFiles        []string
	CgoFiles       []string
	IgnoredGoFiles []string
	ImportMap      map[string]string
	DepOnly        bool
	Incomplete     bool
	Error          *struct{ Err string }
	DepsErrors     []*struct{ Err string }
}

// goListExport runs go list -e -deps -export -json for patterns in root and
// returns every listed package, dependencies included, in output order.
func goListExport(t *testing.T, root string, patterns ...string) []*goListPackage {
	t.Helper()

	args := append([]string{"list", "-e", "-deps", "-export", "-json"}, patterns...)
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, stderr.String())
	}

	var packages []*goListPackage
	decoder := json.NewDecoder(bytes.NewReader(output))
	for {
		pkg := &goListPackage{}
		if err := decoder.Decode(pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		packages = append(packages, pkg)
	}
	return packages
}

// newExportImporter returns an importer reading the export data go list
// produced. A package without export data fails the import, so the type
// check reports it instead of skipping it.
func newExportImporter(fset *token.FileSet, packages []*goListPackage) types.Importer {
	exports := make(map[string]string)
	for _, pkg := range packages {
		if pkg.Export != "" {
			exports[pkg.ImportPath] = pkg.Export
		}
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		export, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(export)
	})
}

// mappedImporter resolves import paths through a package's ImportMap before
// handing them to the shared importer.
type mappedImporter struct {
	base      types.Importer
	importMap map[string]string
}

func (m mappedImporter) Import(path string) (*types.Package, error) {
	if mapped, ok := m.importMap[path]; ok {
		path = mapped
	}
	return m.base.Import(path)
}

// typeCheckSlogGateFiles type-checks files as package path and returns the
// info the gate reads. Every type error is collected and returned.
func typeCheckSlogGateFiles(fset *token.FileSet, imp types.Importer, path string, files []*ast.File) (*types.Info, []error) {
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	var typeErrors []error
	config := &types.Config{
		Importer: imp,
		Error:    func(err error) { typeErrors = append(typeErrors, err) },
	}
	_, _ = config.Check(path, fset, files, info)
	return info, typeErrors
}

// slogGateOutOfScopeOnly reports whether a package failed to load only
// because build tags exclude all of its Go files and every such file is a
// _test.go file, which leaves nothing in the gate's scope.
func slogGateOutOfScopeOnly(pkg *goListPackage) bool {
	if len(pkg.GoFiles) != 0 || len(pkg.CgoFiles) != 0 || len(pkg.IgnoredGoFiles) == 0 || len(pkg.DepsErrors) != 0 {
		return false
	}
	if pkg.Error == nil || !strings.Contains(pkg.Error.Err, "build constraints exclude all Go files") {
		return false
	}
	for _, name := range pkg.IgnoredGoFiles {
		if !strings.HasSuffix(name, "_test.go") {
			return false
		}
	}
	return true
}

func TestSlogContainerAttributeGateE2E(t *testing.T) {
	t.Parallel()

	root := projectRoot(t)
	dirSet := make(map[string]bool)
	for _, rel := range projectFiles(t) {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		if strings.HasPrefix(dir, scratchPackagePrefix) {
			continue
		}
		dirSet[dir] = true
	}
	if len(dirSet) == 0 {
		t.Fatal("no Go package directory found")
	}
	var patterns []string
	for dir := range dirSet {
		if dir == "." {
			patterns = append(patterns, ".")
		} else {
			patterns = append(patterns, "./"+dir)
		}
	}
	sort.Strings(patterns)

	packages := goListExport(t, root, patterns...)
	fset := token.NewFileSet()
	imp := newExportImporter(fset, packages)

	var violations []slogContainerViolation
	checked := 0
	for _, pkg := range packages {
		if pkg.DepOnly {
			continue
		}
		if slogGateOutOfScopeOnly(pkg) {
			continue
		}
		if pkg.Error != nil || pkg.Incomplete || len(pkg.DepsErrors) != 0 {
			t.Errorf("load %s: error %v, dependency errors %d, incomplete %v", pkg.ImportPath, pkg.Error, len(pkg.DepsErrors), pkg.Incomplete)
			continue
		}
		if len(pkg.GoFiles) == 0 {
			continue
		}
		if pkg.Export == "" {
			t.Errorf("load %s: export data missing", pkg.ImportPath)
			continue
		}

		var files []*ast.File
		for _, name := range pkg.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(pkg.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Errorf("parse %s: %v", name, err)
				continue
			}
			files = append(files, file)
		}
		info, typeErrors := typeCheckSlogGateFiles(fset, mappedImporter{base: imp, importMap: pkg.ImportMap}, pkg.ImportPath, files)
		for _, err := range typeErrors {
			t.Errorf("type-check %s: %v", pkg.ImportPath, err)
		}
		checked++

		for _, v := range findSlogContainerArguments(fset, files, info) {
			if rel, err := filepath.Rel(root, v.Pos.Filename); err == nil {
				v.Pos.Filename = filepath.ToSlash(rel)
			}
			violations = append(violations, v)
		}
	}
	if checked == 0 {
		t.Fatal("no package was type-checked")
	}

	if len(violations) != 0 {
		lines := make([]string, 0, len(violations))
		for _, v := range violations {
			lines = append(lines, v.String())
		}
		t.Errorf("log/slog calls handed container values that are written out through reflection; log selected fields or a LogValuer model instead:\n%s", strings.Join(lines, "\n"))
	}
}

// slogContainerProbeSource exercises the gate. A line ending in a "// want"
// comment must yield exactly one violation with that callee and argument
// type; every other line must yield none.
const slogContainerProbeSource = `package probe

import (
	"context"
	"log/slog"

	storage_models "github.com/gonewx/wicket/storage/models"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	"github.com/gonewx/wicket/validators/models"
)

func probe(logger *slog.Logger, err error) {
	var (
		result    models.ValidationResult
		tokenRes  *models.TokenRequestValidationResult
		custom    *validators_contexts.CustomTokenRequestValidationContext
		code      *storage_models.AuthorizationCode
		results   []*models.ValidationResult
		validated *models.ValidatedTokenRequest
		text      string

		byName        map[string]*models.ValidationResult
		byResult      map[*models.ValidationResult]string
		pair          [2]models.ValidationResult
		validatedList []*models.ValidatedTokenRequest
		validatedPtr  **models.ValidatedTokenRequest
		validatedVal  models.ValidatedTokenRequest
	)

	_ = slog.Any("r", result) // want log/slog.Any github.com/gonewx/wicket/validators/models.ValidationResult
	logger.Error("m", slog.Any("r", tokenRes)) // want log/slog.Any *github.com/gonewx/wicket/validators/models.TokenRequestValidationResult
	logger.InfoContext(context.Background(), "m", slog.Any("c", custom)) // want log/slog.Any *github.com/gonewx/wicket/validators/contexts.CustomTokenRequestValidationContext
	slog.Warn("m", slog.Any("code", code)) // want log/slog.Any *github.com/gonewx/wicket/storage/models.AuthorizationCode
	logger.Info("m", slog.Group("g", "r", tokenRes)) // want log/slog.Group *github.com/gonewx/wicket/validators/models.TokenRequestValidationResult
	_ = logger.With(slog.Any("r", result)) // want log/slog.Any github.com/gonewx/wicket/validators/models.ValidationResult
	logger.Error("m", "k", tokenRes) // want (*log/slog.Logger).Error *github.com/gonewx/wicket/validators/models.TokenRequestValidationResult
	_ = slog.Any("rs", results) // want log/slog.Any []*github.com/gonewx/wicket/validators/models.ValidationResult
	_ = slog.Any("mv", byName) // want log/slog.Any map[string]*github.com/gonewx/wicket/validators/models.ValidationResult
	_ = slog.Any("mk", byResult) // want log/slog.Any map[*github.com/gonewx/wicket/validators/models.ValidationResult]string
	_ = slog.Any("a", pair) // want log/slog.Any [2]github.com/gonewx/wicket/validators/models.ValidationResult
	_ = slog.Any("vs", validatedList) // want log/slog.Any []*github.com/gonewx/wicket/validators/models.ValidatedTokenRequest
	_ = slog.Any("vp", validatedPtr) // want log/slog.Any **github.com/gonewx/wicket/validators/models.ValidatedTokenRequest
	_ = slog.AnyValue(result) // want log/slog.AnyValue github.com/gonewx/wicket/validators/models.ValidationResult

	// Allowed: ValidatedTokenRequest and *ValidatedTokenRequest implement
	// slog.LogValuer themselves.
	logger.Info("m", slog.Any("v", validated))
	logger.Info("m", slog.Any("vv", validatedVal))
	logger.Error("m", slog.Any("error", err))
	logger.Error("m", "error", err)
	logger.Debug("m", slog.Any("s", text), "t", text)
}
`

func TestSlogContainerAttributeGateDiscriminatesE2E(t *testing.T) {
	t.Parallel()

	root := projectRoot(t)
	packages := goListExport(t, root,
		slogPackagePath,
		"context",
		slogGateValidatorModels,
		slogGateValidatorContext,
		slogGateStorageModels,
	)
	for _, pkg := range packages {
		if pkg.DepOnly {
			// A missing dependency surfaces through the importer as a
			// type error below.
			continue
		}
		if pkg.Error != nil || pkg.Export == "" {
			t.Fatalf("load %s: error %v, export %q", pkg.ImportPath, pkg.Error, pkg.Export)
		}
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "probe.go", slogContainerProbeSource, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse probe: %v", err)
	}
	info, typeErrors := typeCheckSlogGateFiles(fset, newExportImporter(fset, packages), "example.com/probe", []*ast.File{file})
	for _, err := range typeErrors {
		t.Errorf("type-check probe: %v", err)
	}
	if len(typeErrors) != 0 {
		t.FailNow()
	}

	want := make(map[string]bool)
	for i, line := range strings.Split(slogContainerProbeSource, "\n") {
		if _, expectation, ok := strings.Cut(line, "// want "); ok {
			want[fmt.Sprintf("%d %s", i+1, strings.TrimSpace(expectation))] = true
		}
	}
	if len(want) != 14 {
		t.Fatalf("probe declares %d expected violations, want 14", len(want))
	}

	got := make(map[string]bool)
	for _, v := range findSlogContainerArguments(fset, []*ast.File{file}, info) {
		key := fmt.Sprintf("%d %s %s", v.Pos.Line, v.Function, v.ArgType)
		if got[key] {
			t.Errorf("duplicate violation %s", key)
		}
		got[key] = true
	}

	for key := range want {
		if !got[key] {
			t.Errorf("missed violation %s", key)
		}
	}
	for key := range got {
		if !want[key] {
			t.Errorf("unexpected violation %s", key)
		}
	}
}
