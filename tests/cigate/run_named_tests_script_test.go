// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package cigate_test runs the scripts CI gates rely on against temporary
// fixture modules, so that a weakened gate fails a test.
package cigate_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	missingSummary = "tests did not PASS (failed, skipped or not run):"
	skippedSummary = "tests were SKIPPED (at any level):"
)

const fixtureTests = `package fixture

import (
	"fmt"
	"testing"
)

func TestPass(t *testing.T) {}

// A name ending in TestPass, so that only the ^ anchor of -run excludes it.
func TestOtherTestPass(t *testing.T) {}

func TestPassWithSubtest(t *testing.T) {
	t.Run("sub", func(t *testing.T) {})
}

func TestTopSkip(t *testing.T) { t.Skip("top skip") }

func TestSubSkip(t *testing.T) {
	t.Run("ok", func(t *testing.T) {})
	t.Run("skipped case", func(t *testing.T) {
		t.Run("deep", func(t *testing.T) { t.Skip("sub skip") })
	})
}

func TestGluedSkip(t *testing.T) {
	fmt.Print("\xffno newline")
	t.SkipNow()
}

func TestFail(t *testing.T) { t.Fatal("fixture failure detail") }
`

// exitNonZeroMain fails the package although every test passes. Listing stays
// successful, so only the exit status of the run itself reveals the failure.
const exitNonZeroMain = `package fixture

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	code := m.Run()
	if flag.Lookup("test.list").Value.String() == "" {
		code = 1
	}
	os.Exit(code)
}
`

// runNothingMain lists tests but exits 0 without running any of them.
const runNothingMain = `package fixture

import (
	"flag"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	flag.Parse()
	if flag.Lookup("test.list").Value.String() == "" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}
`

func TestRunNamedTestsScript(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		extra       string // content of an additional fixture file
		args        []string
		wantSuccess bool
		wantMissing []string // exact entries of the PASS summary
		wantSkipped []string // exact entries of the skip summary
		want        []string
		unwanted    []string
	}{
		"all pass": {
			args:        []string{".", "TestPass", "TestPassWithSubtest"},
			wantSuccess: true,
			want:        []string{"\n--- PASS: TestPass (", "\n--- PASS: TestPassWithSubtest (", "    --- PASS: TestPassWithSubtest/sub ("},
			unwanted:    []string{"=== RUN   TestTopSkip"},
		},
		"names that contain a listed name do not run": {
			args:        []string{".", "TestPass"},
			wantSuccess: true,
			want:        []string{"\n--- PASS: TestPass ("},
			unwanted:    []string{"=== RUN   TestPassWithSubtest", "=== RUN   TestOtherTestPass"},
		},
		"top level skip": {
			args:        []string{".", "TestPass", "TestTopSkip"},
			wantMissing: []string{"TestTopSkip"},
			wantSkipped: []string{"TestTopSkip"},
		},
		"subtest skip": {
			args:        []string{".", "TestPass", "TestSubSkip"},
			wantSkipped: []string{"TestSubSkip/skipped_case/deep"},
			want:        []string{"\n--- PASS: TestSubSkip ("},
		},
		"skip line glued to output": {
			args:        []string{".", "TestPassWithSubtest", "TestGluedSkip"},
			wantMissing: []string{"TestGluedSkip"},
			wantSkipped: []string{"TestGluedSkip"},
			want:        []string{"no newline--- SKIP: TestGluedSkip ("},
		},
		"failure": {
			args:        []string{".", "TestPass", "TestFail"},
			wantMissing: []string{"TestFail"},
			want:        []string{"fixture failure detail", "\n--- FAIL: TestFail (", "go test failed with exit status 1"},
		},
		"failure and subtest skip are both reported": {
			args:        []string{".", "TestFail", "TestSubSkip"},
			wantMissing: []string{"TestFail"},
			wantSkipped: []string{"TestSubSkip/skipped_case/deep"},
			want:        []string{"fixture failure detail"},
		},
		"package fails with every test passing": {
			extra: exitNonZeroMain,
			args:  []string{".", "TestPass"},
			want:  []string{"\n--- PASS: TestPass (", "go test failed with exit status 1"},
		},
		"package succeeds without running the test": {
			extra:       runNothingMain,
			args:        []string{".", "TestPass"},
			wantMissing: []string{"TestPass"},
			unwanted:    []string{"go test failed", "=== RUN"},
		},
		"unknown name": {
			args:     []string{".", "TestPass", "TestAbsent"},
			want:     []string{"test not found in .: TestAbsent"},
			unwanted: []string{"=== RUN"},
		},
		"prefix of an existing name": {
			args:     []string{".", "TestPassWith"},
			want:     []string{"test not found in .: TestPassWith"},
			unwanted: []string{"=== RUN"},
		},
		"compile error": {
			extra:    "package fixture\n\nvar _ = undefinedFixtureSymbol\n",
			args:     []string{".", "TestPass"},
			want:     []string{"undefinedFixtureSymbol", "go test -list failed for ."},
			unwanted: []string{"test not found", "=== RUN"},
		},
		"no names": {
			args:     []string{"."},
			want:     []string{"usage: run-named-tests.sh"},
			unwanted: []string{"=== RUN"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			output, ok := runNamedTests(t, tt.extra, tt.args)
			if ok != tt.wantSuccess {
				t.Errorf("success = %v, want %v", ok, tt.wantSuccess)
			}
			if got := summaryEntries(output, missingSummary); !slices.Equal(got, tt.wantMissing) {
				t.Errorf("PASS summary = %q, want %q", got, tt.wantMissing)
			}
			if got := summaryEntries(output, skippedSummary); !slices.Equal(got, tt.wantSkipped) {
				t.Errorf("skip summary = %q, want %q", got, tt.wantSkipped)
			}
			for _, want := range tt.want {
				if !strings.Contains(output, want) {
					t.Errorf("output does not contain %q", want)
				}
			}
			for _, unwanted := range tt.unwanted {
				if strings.Contains(output, unwanted) {
					t.Errorf("output contains %q", unwanted)
				}
			}
			if t.Failed() {
				t.Logf("script output:\n%s", output)
			}
		})
	}
}

// runNamedTests runs the script in a fresh fixture module and reports its
// combined output and whether it exited 0. A missing tool fails the test.
func runNamedTests(t *testing.T, extra string, args []string) (string, bool) {
	t.Helper()

	for _, tool := range []string{"bash", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required: %v", tool, err)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", ".github", "scripts", "run-named-tests.sh"))
	if err != nil {
		t.Fatalf("resolve script path: %v", err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("script is required: %v", err)
	}

	dir := t.TempDir()
	files := map[string]string{
		"go.mod":          "module fixture\n\ngo 1.21\n",
		"fixture_test.go": fixtureTests,
	}
	if extra != "" {
		files["extra_test.go"] = extra
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOENV=off", "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOPROXY=off")
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("run script: %v", err)
	}
	return string(output), err == nil
}

// summaryEntries returns the indented entries following the header line.
func summaryEntries(output string, header string) []string {
	_, rest, found := strings.Cut(output, "\n"+header+"\n")
	if !found {
		return nil
	}
	var entries []string
	for _, line := range strings.Split(rest, "\n") {
		entry, ok := strings.CutPrefix(line, "  ")
		if !ok {
			break
		}
		entries = append(entries, entry)
	}
	return entries
}
