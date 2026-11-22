// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package e2e_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scratchPackagePrefix is the path prefix shared by every scratch package the
// e2e cases create and delete while other cases walk the repository.
const scratchPackagePrefix = "tests/e2e/scratch-"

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

	// An ignore rule does not hide files already in the index, which
	// projectFiles lists through --cached.
	if tracked := runCommand(t, root, "git", "ls-files", "--", scratchPackagePrefix+"*"); strings.TrimSpace(tracked) != "" {
		t.Fatalf("scratch package files are tracked by git:\n%s", tracked)
	}
}

func TestProjectFilesExcludesScratchPackagesE2E(t *testing.T) {
	t.Parallel()

	root := projectRoot(t)
	scratch := filepath.Join(root, filepath.FromSlash(scratchPackagePrefix+"project-files-exclusion"))
	if err := os.RemoveAll(scratch); err != nil {
		t.Fatalf("clear scratch package: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(scratch); err != nil {
			t.Logf("remove scratch package: %v", err)
		}
	})
	writeScratchFile(t, filepath.Join(scratch, "adapter.go"), "package scratchprojectfilesexclusion\n")

	listedGoMod := false
	for _, rel := range projectFiles(t) {
		if strings.HasPrefix(rel, scratchPackagePrefix) {
			t.Fatalf("projectFiles lists scratch package file %s", rel)
		}
		listedGoMod = listedGoMod || rel == "go.mod"
	}
	if !listedGoMod {
		t.Fatal("projectFiles does not list go.mod; the exclusion check proved nothing")
	}
}

func TestReadWalkedProjectFileSkipsVanishedFilesE2E(t *testing.T) {
	t.Parallel()

	content, ok := readWalkedProjectFile(t, "tests/e2e/vanished-walked-file-does-not-exist.go")
	if ok || content != "" {
		t.Fatalf("readWalkedProjectFile on a missing file = (%q, %v), want (\"\", false)", content, ok)
	}

	content, ok = readWalkedProjectFile(t, "go.mod")
	if !ok || !strings.Contains(content, "module ") {
		t.Fatalf("readWalkedProjectFile(go.mod) = (%q, %v), want module content", content, ok)
	}
}
