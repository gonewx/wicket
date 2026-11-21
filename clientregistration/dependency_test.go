// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const clientRegistrationPackage = "github.com/gonewx/wicket/clientregistration"

// packageDependencies lists the import closure of packages, the packages
// themselves included, as the go command resolves it for a build.
func packageDependencies(t *testing.T, packages ...string) []string {
	t.Helper()
	command := exec.Command("go", append([]string{"list", "-deps"}, packages...)...)
	output, err := command.Output()
	if err != nil {
		stderr := ""
		if exitErr, ok := err.(*exec.ExitError); ok {
			stderr = string(exitErr.Stderr)
		}
		t.Fatalf("go list -deps %v: %v\n%s", packages, err, stderr)
	}
	return strings.Fields(string(output))
}

// A host that does not import the client registration package does not
// depend on it: neither the root package nor the composition root nor the
// server host pulls it in.
func TestCorePackagesDoNotDependOnClientRegistration(t *testing.T) {
	t.Parallel()

	for _, core := range []string{
		"github.com/gonewx/wicket",
		"github.com/gonewx/wicket/di",
		"github.com/gonewx/wicket/server",
	} {
		t.Run(core, func(t *testing.T) {
			t.Parallel()
			dependencies := packageDependencies(t, core)
			if !slices.Contains(dependencies, core) {
				t.Fatalf("go list -deps %s does not list the package itself: %v", core, dependencies)
			}
			if slices.Contains(dependencies, clientRegistrationPackage) {
				t.Fatalf("%s depends on %s", core, clientRegistrationPackage)
			}
		})
	}

	// The check can fail: the package itself and a host importing it do
	// list it.
	t.Run("a host importing the package depends on it", func(t *testing.T) {
		t.Parallel()
		if !slices.Contains(packageDependencies(t, clientRegistrationPackage), clientRegistrationPackage) {
			t.Fatalf("go list -deps %s does not list the package", clientRegistrationPackage)
		}
	})
}
