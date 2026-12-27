// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package apigate

import (
	"strconv"
	"strings"
	"testing"
)

// A host that uses the library must not compile the helpers of its tests.
func TestProductPackagesDoNotImportTestHelpers(t *testing.T) {
	checked := 0
	for _, p := range requireModule(t).packages {
		if !shipsWithLibrary(p.path) {
			continue
		}
		checked++
		for _, file := range p.files {
			for _, spec := range file.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(imported+"/", modulePath+"/test/") {
					t.Errorf("%s imports %s", p.path, imported)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no product package was checked")
	}
}
