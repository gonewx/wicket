// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package cigate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// scriptCommand returns a command that runs the named script of
// .github/scripts in a fresh fixture module holding files, keyed by slash
// separated path. A missing tool or script fails the test.
func scriptCommand(t *testing.T, name string, files map[string]string, args []string) *exec.Cmd {
	t.Helper()

	for _, tool := range []string{"bash", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required: %v", tool, err)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", ".github", "scripts", name))
	if err != nil {
		t.Fatalf("resolve script path: %v", err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("script is required: %v", err)
	}

	dir := t.TempDir()
	writeFixture(t, dir, "go.mod", "module fixture\n\ngo 1.21\n")
	for file, content := range files {
		writeFixture(t, dir, file, content)
	}

	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOENV=off", "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOPROXY=off")
	return cmd
}

func writeFixture(t *testing.T, dir, file, content string) {
	t.Helper()

	path := filepath.Join(dir, filepath.FromSlash(file))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create directory of %s: %v", file, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", file, err)
	}
}
