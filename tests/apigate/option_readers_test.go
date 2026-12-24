// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package apigate

import (
	"bufio"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"slices"
	"strings"
	"testing"
)

// optionPackages declare the structs a host configures the server with: every
// exported struct of these packages is checked.
var optionPackages = []string{"config/options"}

// optionTypes are further structs a host fills in.
var optionTypes = []string{
	"auth/jwt.Options",
	"auth/jwt.TokenValidationParameters",
	"auth/google.Options",
	"auth/facebook.Options",
	"clientassertion.Options",
	"clientcert.Options",
	"clientregistration.Options",
	"dpop.Options",
	"pushedauth.Options",
	"oidcverify.ProviderConfig",
	"storage/models.ApiResource",
	"storage/models.ApiScope",
	"storage/models.Client",
	"storage/models.IdentityResource",
	"storage/models.Resource",
}

const unreadRegistry = "testdata/unread_options.txt"

// TestOptionsAreReadByProductCode fails when a host can set an option nothing
// reads. Copying one option to another of the same name is no read. Options known
// to have no effect are registered in testdata/unread_options.txt; an entry
// whose option is read by now, or does not exist, has to be removed.
func TestOptionsAreReadByProductCode(t *testing.T) {
	module := requireModule(t)
	fields := map[*types.Var]string{}
	addStruct := func(p *modulePackage, name string) bool {
		object, ok := p.types.Scope().Lookup(name).(*types.TypeName)
		if !ok {
			return false
		}
		structure, ok := object.Type().Underlying().(*types.Struct)
		if !ok {
			return false
		}
		for i := range structure.NumFields() {
			if field := structure.Field(i); field.Exported() && !field.Embedded() {
				fields[field.Origin()] = strings.TrimPrefix(p.path, modulePath+"/") + "." + name + "." + field.Name()
			}
		}
		return true
	}
	for _, path := range optionPackages {
		p := module.byPath[modulePath+"/"+path]
		for _, name := range p.types.Scope().Names() {
			if token.IsExported(name) {
				addStruct(p, name)
			}
		}
	}
	for _, qualified := range optionTypes {
		dot := strings.LastIndex(qualified, ".")
		p := module.byPath[modulePath+"/"+qualified[:dot]]
		if p == nil || !addStruct(p, qualified[dot+1:]) {
			t.Errorf("%s is no struct of the module", qualified)
		}
	}

	read := map[string]bool{}
	for _, p := range module.packages {
		if !shipsWithLibrary(p.path) {
			continue
		}
		for _, file := range p.files {
			ignored := writesAndCopies(file, func(target *ast.Ident) bool {
				field, ok := p.info.Uses[target].(*types.Var)
				return ok && fields[field.Origin()] != ""
			})
			ast.Inspect(file, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || ignored[selector] {
					return true
				}
				if selection := p.info.Selections[selector]; selection != nil && selection.Kind() == types.FieldVal {
					if name, tracked := fields[selection.Obj().(*types.Var).Origin()]; tracked {
						read[name] = true
					}
				}
				return true
			})
		}
	}

	registered := readRegistry(t)
	var names []string
	for _, name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		switch {
		case !read[name] && !registered[name]:
			t.Errorf("%s is read by no product code: wire it, or register it in %s", name, unreadRegistry)
		case read[name] && registered[name]:
			t.Errorf("%s is read by now: remove it from %s", name, unreadRegistry)
		}
		delete(registered, name)
	}
	for name := range registered {
		t.Errorf("%s registered in %s does not exist", name, unreadRegistry)
	}
}

// writesAndCopies returns the selectors of file that are assigned to, or whose
// value only moves to an option, as isOption tells, of the same name.
func writesAndCopies(file *ast.File, isOption func(*ast.Ident) bool) map[*ast.SelectorExpr]bool {
	ignored := map[*ast.SelectorExpr]bool{}
	copied := func(target *ast.Ident, value ast.Expr) {
		if selector, ok := ast.Unparen(value).(*ast.SelectorExpr); ok && selector.Sel.Name == target.Name && isOption(target) {
			ignored[selector] = true
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			if node.Tok != token.ASSIGN {
				return true
			}
			for i, left := range node.Lhs {
				if selector, ok := ast.Unparen(left).(*ast.SelectorExpr); ok {
					ignored[selector] = true
					if len(node.Lhs) == len(node.Rhs) {
						copied(selector.Sel, node.Rhs[i])
					}
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := node.Key.(*ast.Ident); ok {
				copied(key, node.Value)
			}
		}
		return true
	})
	return ignored
}

func readRegistry(t *testing.T) map[string]bool {
	t.Helper()
	file, err := os.Open(unreadRegistry)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	registered := map[string]bool{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); line != "" && !strings.HasPrefix(line, "#") {
			registered[line] = true
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return registered
}
