package e2e_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const (
	apacheUpstreamCopyrightLine = "// Copyright (c) Brock Allen & Dominick Baier. All rights reserved."
	apacheUpstreamLicenseLine   = "// Licensed under the Apache License, Version 2.0."
	apacheUpstreamHeaderWindow  = 5
)

func TestApacheProvenanceDeclarationE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	rows := readLedgerRows(t, filepath.Join(evidenceRoot, ledgerFileName))

	apacheRefs := map[string]string{}
	business := 0
	testFiles := 0
	for _, row := range rows {
		if row.SourceClass != "B" {
			continue
		}
		apacheRefs[currentApachePath(row.Path)] = row.RefPath
		switch row.Kind {
		case "business":
			business++
		case "test":
			testFiles++
		}
	}
	if len(apacheRefs) != 273 {
		t.Fatalf("Apache-origin row count = %d, want 273", len(apacheRefs))
	}
	if business != 246 {
		t.Fatalf("Apache-origin business row count = %d, want 246", business)
	}
	if testFiles != 27 {
		t.Fatalf("Apache-origin test row count = %d, want 27", testFiles)
	}

	provenance := readProjectFile(t, "PROVENANCE.md")
	for _, want := range []string{
		"IdentityServer4 Apache reference: tag `4.1.1`",
		"Brock Allen & Dominick Baier",
		"gonewx/gois main@5d5f97c",
		"Evidence ledger commit: `694508f`",
		"Apache-origin rows copied: `273`",
		"Business files: `246`",
		"Epic 1 migrated tests: `27`",
		"Method-level review records and increment handoff records are maintained in the project's evidence archive",
	} {
		if !strings.Contains(provenance, want) {
			t.Fatalf("PROVENANCE.md missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"Due" + "ndeSoftware",
		"Due" + "nde 6." + "1.4",
		"LicenseValidator",
		"ValidateResourceIndicators",
	} {
		if strings.Contains(provenance, forbidden) {
			t.Fatalf("PROVENANCE.md contains forbidden text %q", forbidden)
		}
	}

	notice := readProjectFile(t, "NOTICE")
	if !strings.Contains(notice, "See PROVENANCE.md") {
		t.Fatalf("NOTICE does not reference PROVENANCE.md")
	}

	for rel := range apacheRefs {
		if _, err := os.Stat(filepath.Join(projectRoot(t), rel)); err != nil {
			t.Fatalf("Apache-origin path %s not present: %v", rel, err)
		}
	}
}

func TestApacheFromCommentsAndForbiddenCodeE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	rows := readLedgerRows(t, filepath.Join(evidenceRoot, ledgerFileName))
	apacheRefs := map[string]string{}
	for _, row := range rows {
		if row.SourceClass == "B" {
			apacheRefs[currentApachePath(row.Path)] = row.RefPath
		}
	}

	for _, rel := range goFiles(t) {
		if _, ok := apacheRefs[rel]; !ok {
			continue
		}
		content, ok := readWalkedProjectFile(t, rel)
		if !ok {
			continue
		}
		for lineNo, line := range strings.Split(content, "\n") {
			if !strings.HasPrefix(line, "// From:") {
				continue
			}
			if strings.Contains(line, "Due"+"nde") || strings.Contains(line, "6."+"1.4") || strings.Contains(line, "Due"+"ndeSoftware") {
				t.Fatalf("%s:%d contains forbidden From provenance: %s", rel, lineNo+1, line)
			}
			wantRef, ok := apacheRefs[rel]
			if !ok {
				t.Fatalf("%s:%d has From comment outside Apache-origin ledger: %s", rel, lineNo+1, line)
			}
			want := "// From: IdentityServer4/" + wantRef
			if line != want {
				t.Fatalf("%s:%d From comment = %q, want %q", rel, lineNo+1, line, want)
			}
		}

		for _, forbidden := range []string{
			"Due" + "ndeSoftware",
			"Due" + "nde Software",
			"LicenseValidator",
			"ValidateResourceIndicators",
			"ResourceIndicator",
		} {
			if strings.Contains(content, forbidden) {
				t.Fatalf("%s contains forbidden independent subsystem/v5+ token %q", rel, forbidden)
			}
		}
	}
}

func TestApacheScopeExcludesIndependentSubsystemsE2E(t *testing.T) {
	t.Parallel()

	for _, rel := range []string{
		"services/impl/key_manager.go",
		"services/impl/key_material_service.go",
		"services/impl/automatic_key_manager_storage.go",
		"services/impl/data_protection_key_protector.go",
		"services/impl/file_system_key_storage.go",
		"services/impl/memory_key_storage_cache.go",
		"services/impl/user_session.go",
		"services/impl/server_urls.go",
		"validators/resource_validator.go",
	} {
		if _, err := os.Stat(filepath.Join(projectRoot(t), rel)); err == nil {
			t.Fatalf("independent subsystem subsystem path was copied: %s", rel)
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat %s: %v", rel, err)
		}
	}
}

func TestApacheEvidenceReportsE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	for _, rel := range []string{
		"risk-acceptance-5.5-item3-item4.md",
		"buc" + "ket-b-method-diff-review-2026-07-07.md",
		"buc" + "ket-c-increment-handoff-2026-07-07.md",
	} {
		if _, err := os.Stat(filepath.Join(evidenceRoot, rel)); err != nil {
			t.Fatalf("evidence file %s missing: %v", rel, err)
		}
	}
}

func goFiles(t *testing.T) []string {
	t.Helper()

	var files []string
	for _, rel := range projectFiles(t) {
		if strings.HasSuffix(rel, ".go") {
			files = append(files, rel)
		}
	}
	return files
}

func currentApachePath(ledgerPath string) string {
	switch ledgerPath {
	case "config/options/identity_server_options.go":
		return "config/options/wicket_options.go"
	case "config/options/mock/test_identity_server_options.go":
		return "config/options/mock/test_wicket_options.go"
	case "models/identity_server_user.go":
		return "models/local_user.go"
	case "test/integration/common/identity_server_pipeline.go":
		return "test/integration/common/wicket_pipeline.go"
	case "tools/identity_server_tools.go":
		return "tools/token_tools.go"
	case "di/core.go":
		return "di/dsl_core.go"
	case "di/crypto.go":
		return "di/dsl_crypto.go"
	case "di/additional.go":
		return "di/dsl_additional.go"
	case "di/message_cookie.go":
		return "di/dsl_message_cookie.go"
	default:
		return ledgerPath
	}
}

// hasApacheUpstreamHeader reports whether the upstream copyright line is
// immediately followed by the Apache 2.0 license line, with both lines inside
// the first apacheUpstreamHeaderWindow lines of content.
func hasApacheUpstreamHeader(content string) bool {
	lines := strings.SplitN(content, "\n", apacheUpstreamHeaderWindow+1)
	if len(lines) > apacheUpstreamHeaderWindow {
		lines = lines[:apacheUpstreamHeaderWindow]
	}
	for i := 0; i+1 < len(lines); i++ {
		if strings.TrimSuffix(lines[i], "\r") == apacheUpstreamCopyrightLine &&
			strings.TrimSuffix(lines[i+1], "\r") == apacheUpstreamLicenseLine {
			return true
		}
	}
	return false
}

// apacheOriginHeaderViolations checks every source class B ledger row (mapped
// through currentApachePath) under root and returns the sorted current paths
// whose file is missing or lacks the upstream Apache header, plus the number
// of distinct paths checked. It is a one-way gate: files outside source class
// B are never inspected.
func apacheOriginHeaderViolations(t *testing.T, root string, rows []ledgerRow) ([]string, int) {
	t.Helper()

	seen := map[string]bool{}
	var violations []string
	for _, row := range rows {
		if row.SourceClass != "B" {
			continue
		}
		rel := currentApachePath(row.Path)
		if seen[rel] {
			continue
		}
		seen[rel] = true
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, fs.ErrNotExist) {
			violations = append(violations, rel)
			continue
		}
		if err != nil {
			t.Fatalf("read Apache-origin file %s: %v", rel, err)
		}
		if !hasApacheUpstreamHeader(string(data)) {
			violations = append(violations, rel)
		}
	}
	sort.Strings(violations)
	return violations, len(seen)
}

func TestApacheOriginFilesCarryUpstreamHeaderE2E(t *testing.T) {
	t.Parallel()

	rows := readLedgerRows(t, filepath.Join(evidenceRepositoryRoot(t), ledgerFileName))
	violations, checked := apacheOriginHeaderViolations(t, projectRoot(t), rows)
	if checked == 0 {
		t.Fatalf("Apache-origin header gate checked no source class B rows")
	}
	if len(violations) > 0 {
		t.Fatalf("Apache-origin files missing upstream Apache header (%d of %d):\n%s",
			len(violations), checked, strings.Join(violations, "\n"))
	}
}

func TestApacheOriginHeaderGateDetectsMissingHeaderE2E(t *testing.T) {
	t.Parallel()

	source := strings.ReplaceAll(readProjectFile(t, "di/dsl_core.go"), "\r\n", "\n")
	if !hasApacheUpstreamHeader(source) {
		t.Fatalf("fixture source di/dsl_core.go lacks the upstream Apache header")
	}
	lines := strings.Split(source, "\n")
	if len(lines) < 3 || lines[0] != apacheUpstreamCopyrightLine || lines[1] != apacheUpstreamLicenseLine {
		t.Fatalf("fixture source di/dsl_core.go does not start with the upstream Apache header")
	}
	body := strings.Join(lines[2:], "\n")
	filler := "// fixture filler\n"

	variants := map[string]string{
		"fixture/full.go":           source,
		"fixture/full_crlf.go":      strings.ReplaceAll(source, "\n", "\r\n"),
		"fixture/stripped.go":       body,
		"fixture/copyright_only.go": lines[0] + "\n" + body,
		"fixture/non_adjacent.go":   lines[0] + "\n" + filler + lines[1] + "\n" + body,
		"fixture/past_window.go":    strings.Repeat(filler, apacheUpstreamHeaderWindow) + lines[0] + "\n" + lines[1] + "\n" + body,
		"fixture/other_class.go":    body,
		"fixture/at_window_edge.go": strings.Repeat(filler, apacheUpstreamHeaderWindow-2) + lines[0] + "\n" + lines[1] + "\n" + body,
		"fixture/license_only.go":   lines[1] + "\n" + body,
		"fixture/reversed.go":       lines[1] + "\n" + lines[0] + "\n" + body,
		"di/dsl_core.go":            body,
	}
	root := t.TempDir()
	for rel, content := range variants {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create fixture dir for %s: %v", rel, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", rel, err)
		}
	}

	rows := []ledgerRow{
		{Path: "fixture/full.go", SourceClass: "B"},
		{Path: "fixture/full_crlf.go", SourceClass: "B"},
		{Path: "fixture/stripped.go", SourceClass: "B"},
		{Path: "fixture/copyright_only.go", SourceClass: "B"},
		{Path: "fixture/non_adjacent.go", SourceClass: "B"},
		{Path: "fixture/past_window.go", SourceClass: "B"},
		{Path: "di/core.go", SourceClass: "B"},
		{Path: "di/dsl_core.go", SourceClass: "B"},
		{Path: "fixture/at_window_edge.go", SourceClass: "B"},
		{Path: "fixture/license_only.go", SourceClass: "B"},
		{Path: "fixture/reversed.go", SourceClass: "B"},
		{Path: "fixture/absent.go", SourceClass: "B"},
		{Path: "fixture/other_class.go", SourceClass: "C"},
	}
	violations, checked := apacheOriginHeaderViolations(t, root, rows)

	want := []string{
		"di/dsl_core.go",
		"fixture/absent.go",
		"fixture/copyright_only.go",
		"fixture/license_only.go",
		"fixture/non_adjacent.go",
		"fixture/past_window.go",
		"fixture/reversed.go",
		"fixture/stripped.go",
	}
	if !reflect.DeepEqual(violations, want) {
		t.Fatalf("Apache-origin header violations = %q, want %q", violations, want)
	}
	if checked != 11 {
		t.Fatalf("Apache-origin header gate checked %d rows, want 11", checked)
	}
}
