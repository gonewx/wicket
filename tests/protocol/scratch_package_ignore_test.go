// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package protocol_test

import (
	"os/exec"
	"strings"
	"testing"
)

// scratchPackagePrefix is the path prefix shared by every scratch package the
// protocol cases create and delete while the e2e content guards walk the
// repository in parallel.
const scratchPackagePrefix = "tests/protocol/scratch-"

func TestScratchPackagesAreIgnoredByGitE2E(t *testing.T) {
	t.Parallel()

	root := projectRoot(t)
	for _, dir := range []string{
		scratchConformanceDir,
		scratchClientRegistrationDir,
		scratchPushedAuthorizationDir,
		scratchSessionKeymgmtDir,
		scratchOperationalContractDir,
	} {
		if !strings.HasPrefix(dir, scratchPackagePrefix) {
			t.Fatalf("scratch package %s is outside the ignored %s* prefix", dir, scratchPackagePrefix)
		}
		cmd := exec.Command("git", "check-ignore", "-q", "--no-index", dir+"/x.go")
		cmd.Dir = root
		if err := cmd.Run(); err != nil {
			t.Fatalf("git check-ignore does not match scratch package %s: %v", dir, err)
		}
	}

	// An ignore rule does not hide files already in the index, which the e2e
	// projectFiles walk lists through --cached.
	if tracked := runCommand(t, root, "git", "ls-files", "--", scratchPackagePrefix+"*"); strings.TrimSpace(tracked) != "" {
		t.Fatalf("scratch package files are tracked by git:\n%s", tracked)
	}
}
