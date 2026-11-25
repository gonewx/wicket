// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package cigate_test

import (
	"bytes"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// listedFixture is the checked package. The benchmarks must not count as
// tests; the name of the second contains Test, so that only the ^ anchor of
// the filter excludes it.
const listedFixture = `package listed

import (
	"fmt"
	"testing"
)

func TestA(t *testing.T) {}

func TestB(t *testing.T) {}

func BenchmarkA(b *testing.B) {}

func BenchmarkTestA(b *testing.B) {}

func FuzzA(f *testing.F) {}

func Example_a() {
	fmt.Println("a")
	// Output: a
}
`

const benchmarkOnlyFixture = `package listed

import "testing"

func BenchmarkA(b *testing.B) {}
`

// otherFixture is a sibling package whose tests must never be reported.
const otherFixture = `package other

import "testing"

func TestOther(t *testing.T) {}
`

// failAfterListMain lists the tests and then fails the package, so that only
// the exit status of go test -list reveals the failure.
const failAfterListMain = `package listed

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	m.Run()
	os.Exit(1)
}
`

func unlistedLine(name string) string {
	return "unlisted: " + name + " (run it in a fresh clone without the evidence repository first: add it to an executed list if it passes there, to E2E_EXCLUDED_TESTS if it fails only for lack of the evidence repository)"
}

func TestCheckTestListsScript(t *testing.T) {
	t.Parallel()

	const (
		passLine   = "all 4 tests in ./gate/listed/ are listed exactly once"
		failedLine = "go test -list failed for ./gate/listed/"
		emptyLine  = "no tests listed in ./gate/listed/; failing loudly"
	)
	allArgs := []string{"./gate/listed/", "LIST_ONE", "LIST_TWO", "LIST_EXCLUDED"}

	tests := map[string]struct {
		fixture    string // replaces listedFixture
		extra      string // content of an additional file of the package
		args       []string
		lists      map[string]string
		wantCode   int
		wantReport []string // exact script lines of stdout, in order
		wantOutput []string // go output that must be visible on stdout or stderr
		wantStderr string   // exact stderr
		inStderr   string   // text stderr must contain
	}{
		"every test listed once": {
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA FuzzA", "LIST_TWO": "Example_a", "LIST_EXCLUDED": "TestB"},
			wantReport: []string{passLine},
		},
		"single list": {
			args:       []string{"./gate/listed/", "LIST_ONE"},
			lists:      map[string]string{"LIST_ONE": "TestA TestB\nFuzzA  Example_a"},
			wantReport: []string{passLine},
		},
		"only named lists are read": {
			args:       []string{"./gate/listed/", "LIST_ONE"},
			lists:      map[string]string{"LIST_ONE": "TestA FuzzA Example_a", "LIST_TWO": "TestB"},
			wantCode:   1,
			wantReport: []string{unlistedLine("TestB")},
		},
		"unlisted test, fuzz test and example": {
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA", "LIST_TWO": "", "LIST_EXCLUDED": ""},
			wantCode:   1,
			wantReport: []string{unlistedLine("TestB"), unlistedLine("FuzzA"), unlistedLine("Example_a")},
		},
		"every list empty": {
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "", "LIST_TWO": "", "LIST_EXCLUDED": ""},
			wantCode:   1,
			wantReport: []string{unlistedLine("TestA"), unlistedLine("TestB"), unlistedLine("FuzzA"), unlistedLine("Example_a")},
		},
		"duplicate within a list": {
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA TestA FuzzA", "LIST_TWO": "Example_a", "LIST_EXCLUDED": "TestB"},
			wantCode:   1,
			wantReport: []string{"duplicate: TestA (in: LIST_ONE LIST_ONE)"},
		},
		"duplicate between executed lists": {
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA FuzzA", "LIST_TWO": "Example_a FuzzA", "LIST_EXCLUDED": "TestB"},
			wantCode:   1,
			wantReport: []string{"duplicate: FuzzA (in: LIST_ONE LIST_TWO)"},
		},
		"duplicate between an executed list and the excluded list": {
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA FuzzA", "LIST_TWO": "Example_a", "LIST_EXCLUDED": "TestB Example_a"},
			wantCode:   1,
			wantReport: []string{"duplicate: Example_a (in: LIST_TWO LIST_EXCLUDED)"},
		},
		"several duplicates, one line per name": {
			args:     allArgs,
			lists:    map[string]string{"LIST_ONE": "TestA FuzzA TestA", "LIST_TWO": "Example_a FuzzA", "LIST_EXCLUDED": "TestB TestA"},
			wantCode: 1,
			wantReport: []string{
				"duplicate: TestA (in: LIST_ONE LIST_ONE LIST_EXCLUDED)",
				"duplicate: FuzzA (in: LIST_ONE LIST_TWO)",
			},
		},
		"stale names": {
			args:     allArgs,
			lists:    map[string]string{"LIST_ONE": "TestA FuzzA TestGone", "LIST_TWO": "Example_a", "LIST_EXCLUDED": "TestB TestOther"},
			wantCode: 1,
			wantReport: []string{
				"stale: TestGone (not in ./gate/listed/; in: LIST_ONE)",
				"stale: TestOther (not in ./gate/listed/; in: LIST_EXCLUDED)",
			},
		},
		"unlisted, duplicate and stale names are all reported": {
			args:     allArgs,
			lists:    map[string]string{"LIST_ONE": "TestA TestGone", "LIST_TWO": "TestA TestAlsoGone", "LIST_EXCLUDED": "TestB TestGone"},
			wantCode: 1,
			wantReport: []string{
				unlistedLine("FuzzA"),
				unlistedLine("Example_a"),
				"duplicate: TestA (in: LIST_ONE LIST_TWO)",
				"duplicate: TestGone (in: LIST_ONE LIST_EXCLUDED)",
				"stale: TestGone (not in ./gate/listed/; in: LIST_ONE LIST_EXCLUDED)",
				"stale: TestAlsoGone (not in ./gate/listed/; in: LIST_TWO)",
			},
		},
		"unset list variable": {
			args:     []string{"./gate/listed/", "LIST_ONE", "LIST_UNSET_IN_FIXTURE"},
			lists:    map[string]string{"LIST_ONE": "TestA TestB FuzzA Example_a"},
			wantCode: 1,
			inStderr: "unbound variable",
		},
		"compile error": {
			extra:      "package listed\n\nvar _ = undefinedFixtureSymbol\n",
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA", "LIST_TWO": "TestA", "LIST_EXCLUDED": "TestGone"},
			wantCode:   1,
			wantReport: []string{failedLine},
			wantOutput: []string{"undefinedFixtureSymbol", "[build failed]"},
		},
		"package fails after listing": {
			extra:      failAfterListMain,
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA FuzzA", "LIST_TWO": "Example_a", "LIST_EXCLUDED": "TestB"},
			wantCode:   1,
			wantReport: []string{failedLine},
			wantOutput: []string{"Example_a\n", "FAIL\tfixture/gate/listed"},
		},
		"no tests and empty lists": {
			fixture:    benchmarkOnlyFixture,
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "", "LIST_TWO": "", "LIST_EXCLUDED": ""},
			wantCode:   1,
			wantReport: []string{emptyLine},
			wantOutput: []string{"BenchmarkA\n"},
		},
		"no tests and stale names": {
			fixture:    benchmarkOnlyFixture,
			args:       allArgs,
			lists:      map[string]string{"LIST_ONE": "TestA", "LIST_TWO": "TestA", "LIST_EXCLUDED": ""},
			wantCode:   1,
			wantReport: []string{emptyLine},
			wantOutput: []string{"BenchmarkA\n"},
		},
		"no arguments": {
			wantCode:   2,
			wantStderr: "usage: check-test-lists.sh <package> <LIST_VARIABLE>...\n",
		},
		"package only": {
			args:       []string{"./gate/listed/"},
			wantCode:   2,
			wantStderr: "usage: check-test-lists.sh <package> <LIST_VARIABLE>...\n",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{
				"gate/listed/listed_test.go": listedFixture,
				"gate/other/other_test.go":   otherFixture,
			}
			if tt.fixture != "" {
				files["gate/listed/listed_test.go"] = tt.fixture
			}
			if tt.extra != "" {
				files["gate/listed/extra_test.go"] = tt.extra
			}
			cmd := scriptCommand(t, "check-test-lists.sh", files, tt.args)
			// Keep the messages of bash itself untranslated.
			cmd.Env = append(cmd.Env, "LC_ALL=C")
			for variable, value := range tt.lists {
				cmd.Env = append(cmd.Env, variable+"="+value)
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if err != nil && !errors.As(err, &exitErr) {
				t.Fatalf("run script: %v", err)
			}

			if got := cmd.ProcessState.ExitCode(); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d", got, tt.wantCode)
			}
			if got := reportLines(stdout.String()); !slices.Equal(got, tt.wantReport) {
				t.Errorf("report = %q, want %q", got, tt.wantReport)
			}
			// Without go output to show, stdout holds nothing but the report.
			if len(tt.wantOutput) == 0 {
				want := ""
				if len(tt.wantReport) != 0 {
					want = strings.Join(tt.wantReport, "\n") + "\n"
				}
				if stdout.String() != want {
					t.Errorf("stdout = %q, want %q", stdout.String(), want)
				}
			}
			for _, want := range tt.wantOutput {
				if !strings.Contains(stdout.String()+stderr.String(), want) {
					t.Errorf("output does not contain %q", want)
				}
			}
			if tt.wantStderr != "" && stderr.String() != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
			if !strings.Contains(stderr.String(), tt.inStderr) {
				t.Errorf("stderr does not contain %q", tt.inStderr)
			}
			if t.Failed() {
				t.Logf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
			}
		})
	}
}

// reportLines returns the lines the script itself writes to stdout, leaving
// out the go test output it passes through.
func reportLines(stdout string) []string {
	var lines []string
	for line := range strings.Lines(stdout) {
		line = strings.TrimSuffix(line, "\n")
		for _, prefix := range []string{"all ", "unlisted: ", "duplicate: ", "stale: ", "no tests listed ", "go test -list failed "} {
			if strings.HasPrefix(line, prefix) {
				lines = append(lines, line)
			}
		}
	}
	return lines
}
