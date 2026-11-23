// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveEvidenceRootE2E(t *testing.T) {
	t.Parallel()

	siblingName := "wicket-provenance-" + "evidence"
	writeLedger := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, ledgerFileName), []byte("{}\n"), 0o644); err != nil {
			t.Fatalf("write ledger: %v", err)
		}
	}

	tests := []struct {
		name string
		// setup builds the layout under base and returns the project root and
		// the override value.
		setup       func(t *testing.T, base string) (projectRoot, override string)
		wantSuffix  string
		wantErrPart []string
	}{
		{
			name: "unset override uses sibling layout",
			setup: func(t *testing.T, base string) (string, string) {
				writeLedger(t, filepath.Join(base, siblingName))
				return filepath.Join(base, "wicket"), ""
			},
			wantSuffix: siblingName,
		},
		{
			name: "unset override with missing sibling fails",
			setup: func(t *testing.T, base string) (string, string) {
				return filepath.Join(base, "wicket"), ""
			},
			wantErrPart: []string{"sibling evidence repository", siblingName, evidenceRootEnv},
		},
		{
			name: "override pointing at ledger directory is used",
			setup: func(t *testing.T, base string) (string, string) {
				dir := filepath.Join(base, "elsewhere", "archive")
				writeLedger(t, dir)
				return filepath.Join(base, "wicket"), dir + string(filepath.Separator) + "."
			},
			wantSuffix: filepath.Join("elsewhere", "archive"),
		},
		{
			name: "override without ledger fails without sibling fallback",
			setup: func(t *testing.T, base string) (string, string) {
				writeLedger(t, filepath.Join(base, siblingName))
				dir := filepath.Join(base, "empty")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				return filepath.Join(base, "wicket"), dir
			},
			wantErrPart: []string{evidenceRootEnv, "empty", ledgerFileName},
		},
		{
			name: "relative override is rejected",
			setup: func(t *testing.T, base string) (string, string) {
				writeLedger(t, filepath.Join(base, siblingName))
				return filepath.Join(base, "wicket"), "../x"
			},
			wantErrPart: []string{evidenceRootEnv, "absolute path"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := t.TempDir()
			projectRoot, override := tt.setup(t, base)
			got, err := resolveEvidenceRoot(projectRoot, override)
			if len(tt.wantErrPart) > 0 {
				if err == nil {
					t.Fatalf("resolveEvidenceRoot() = %q, want error", got)
				}
				for _, part := range tt.wantErrPart {
					if !strings.Contains(err.Error(), part) {
						t.Fatalf("error %q does not mention %q", err, part)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveEvidenceRoot() error = %v", err)
			}
			want := filepath.Join(base, tt.wantSuffix)
			if got != want {
				t.Fatalf("resolveEvidenceRoot() = %q, want %q", got, want)
			}
		})
	}
}
