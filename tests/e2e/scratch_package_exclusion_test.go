// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// scratchPackagePrefix is the path prefix of the scratch packages the e2e
// cases create and delete while other cases walk the repository. The protocol
// regression package keeps its own scratch packages under
// tests/protocol/scratch-*, which .gitignore excludes the same way.
const scratchPackagePrefix = "tests/e2e/scratch-"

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

func writeScratchFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create scratch directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write scratch file: %v", err)
	}
}
