package e2e_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const (
	apacheUpstreamCopyrightLine = "// Copyright (c) Brock Allen & Dominick Baier. All rights reserved."
	apacheUpstreamLicenseLine   = "// Licensed under the Apache License, Version 2.0."
	apacheUpstreamHeaderWindow  = 5

	apacheProvenanceSplitScopeSentence = "Two ledger rows (`di/inmemory.go` and `di/pluggable_services.go`) were each split into an additional current file (`di/dsl_inmemory.go` and `di/dsl_pluggable_services.go`) that keeps the same gois source and upstream reference path, so the Migrated Files table lists `275` current paths (`248` business)."
)

func TestApacheProvenanceDeclarationE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	rows := readLedgerRows(t, filepath.Join(evidenceRoot, ledgerFileName))

	apacheRefs := map[string]string{}
	ledgerRows := 0
	business := 0
	testFiles := 0
	for _, row := range rows {
		if row.SourceClass != "B" {
			continue
		}
		ledgerRows++
		for _, rel := range currentApachePaths(row.Path) {
			apacheRefs[rel] = row.RefPath
		}
		switch row.Kind {
		case "business":
			business++
		case "test":
			testFiles++
		}
	}
	if ledgerRows != 273 {
		t.Fatalf("Apache-origin ledger row count = %d, want 273", ledgerRows)
	}
	if len(apacheRefs) != 275 {
		t.Fatalf("Apache-origin current path count = %d, want 275", len(apacheRefs))
	}
	for _, split := range []struct{ rel, refSuffix string }{
		{"di/dsl_inmemory.go", "/Configuration/DependencyInjection/BuilderExtensions/InMemory.cs"},
		{"di/dsl_pluggable_services.go", "/Configuration/DependencyInjection/BuilderExtensions/Core.cs"},
	} {
		got, ok := apacheRefs[split.rel]
		if !ok {
			t.Fatalf("Apache-origin current paths missing split file %s", split.rel)
		}
		if !strings.HasSuffix(got, split.refSuffix) {
			t.Fatalf("Apache-origin ref for split file %s = %q, want suffix %q", split.rel, got, split.refSuffix)
		}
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
		apacheProvenanceSplitScopeSentence,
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
			for _, rel := range currentApachePaths(row.Path) {
				apacheRefs[rel] = row.RefPath
			}
		}
	}

	files := goFiles(t)
	if violations := fromCommentViolations(t, projectRoot(t), files, apacheRefs); len(violations) > 0 {
		t.Fatalf("From comment violations (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}

	// Forbidden tokens are scanned only in Apache-origin ledger paths.
	for _, rel := range files {
		content, ok := readWalkedProjectFile(t, rel)
		if !ok {
			continue
		}
		if _, ok := apacheRefs[rel]; !ok {
			continue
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

// looseFromCommentPattern matches line-leading `//` comments with optional
// leading whitespace and optional whitespace between `//` and `From:`, such as
// `// From:`, `\t// From:` and `//From:`.
var looseFromCommentPattern = regexp.MustCompile(`^\s*//\s*From:`)

// fromCommentViolations checks From comment lines in files (relative to root),
// not only Apache-origin ledger paths, and returns one message per violation:
// forbidden From provenance, a From comment outside the Apache-origin ledger
// (refs keyed by current path), or a From comment whose reference differs from
// the ledger. All files are matched loosely (indented or unspaced From lines
// count, see looseFromCommentPattern) for forbidden provenance; in ledger files
// only top-level "// From:" lines are compared with the ledger reference, so
// indented or unspaced From lines there without forbidden provenance stay
// allowed. Files that no longer exist are skipped.
func fromCommentViolations(t *testing.T, root string, files []string, refs map[string]string) []string {
	t.Helper()

	var violations []string
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		wantRef, inLedger := refs[rel]
		for lineNo, line := range strings.Split(string(data), "\n") {
			if !looseFromCommentPattern.MatchString(line) {
				continue
			}
			if strings.Contains(line, "Due"+"nde") || strings.Contains(line, "6."+"1.4") || strings.Contains(line, "Due"+"ndeSoftware") {
				violations = append(violations, fmt.Sprintf("%s:%d contains forbidden From provenance: %s", rel, lineNo+1, line))
				continue
			}
			if !inLedger {
				violations = append(violations, fmt.Sprintf("%s:%d has From comment outside Apache-origin ledger: %s", rel, lineNo+1, line))
				continue
			}
			if !strings.HasPrefix(line, "// From:") {
				continue
			}
			want := "// From: IdentityServer4/" + wantRef
			if line != want {
				violations = append(violations, fmt.Sprintf("%s:%d From comment = %q, want %q", rel, lineNo+1, line, want))
			}
		}
	}
	return violations
}

func TestApacheFromCommentGateDetectsViolationsE2E(t *testing.T) {
	t.Parallel()

	from := "// " + "From: " + trademarkTokenLegacyProduct + "4/"
	unspacedFrom := "//" + "From: " + trademarkTokenLegacyProduct + "4/"
	variants := map[string]string{
		"fixture/outside_ledger.go":  "package fixture\n\n" + from + "x.cs\n",
		"fixture/mismatched_ref.go":  "package fixture\n\n" + from + "src/Other.cs\n",
		"fixture/matching_ref.go":    "package fixture\n\n" + from + "src/Matching.cs\n",
		"fixture/no_from.go":         "package fixture\n\n// plain comment\n",
		"fixture/token_only.go":      "package fixture\n\n// LicenseValidator\n",
		"fixture/indented_from.go":   "package fixture\n\n\t" + from + "x.cs\n",
		"fixture/unspaced_from.go":   "package fixture\n\n" + unspacedFrom + "y.cs\n",
		"fixture/forbidden_loose.go": "package fixture\n\n\t" + unspacedFrom + "Due" + "nde.cs\n",
		// Ledger files compare references only on top-level From lines:
		// indented method-level and unspaced From lines there are reported
		// only for forbidden provenance (DW-523); other method-level From
		// rules are out of scope (DW-506).
		"fixture/ledger_method.go":             "package fixture\n\n" + from + "src/Method.cs\n\n\t" + from + "src/Method.cs#L12\n",
		"fixture/ledger_unspaced.go":           "package fixture\n\n" + from + "src/Unspaced.cs\n" + unspacedFrom + "src/Other.cs\n",
		"fixture/ledger_forbidden_indented.go": "package fixture\n\n" + from + "src/Indented.cs\n\n\t" + from + "src/Due" + "nde.cs#L12\n",
		"fixture/ledger_forbidden_unspaced.go": "package fixture\n\n" + from + "src/Unspaced.cs\n" + unspacedFrom + "6." + "1.4/src/Unspaced.cs\n",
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

	files := []string{"fixture/absent.go"}
	for rel := range variants {
		files = append(files, rel)
	}
	sort.Strings(files)
	refs := map[string]string{
		"fixture/mismatched_ref.go":            "src/Mismatched.cs",
		"fixture/matching_ref.go":              "src/Matching.cs",
		"fixture/absent.go":                    "src/Absent.cs",
		"fixture/ledger_method.go":             "src/Method.cs",
		"fixture/ledger_unspaced.go":           "src/Unspaced.cs",
		"fixture/ledger_forbidden_indented.go": "src/Indented.cs",
		"fixture/ledger_forbidden_unspaced.go": "src/Unspaced.cs",
	}
	violations := fromCommentViolations(t, root, files, refs)

	want := []string{
		"fixture/forbidden_loose.go:3 contains forbidden From provenance: \t" + unspacedFrom + "Due" + "nde.cs",
		"fixture/indented_from.go:3 has From comment outside Apache-origin ledger: \t" + from + "x.cs",
		"fixture/ledger_forbidden_indented.go:5 contains forbidden From provenance: \t" + from + "src/Due" + "nde.cs#L12",
		"fixture/ledger_forbidden_unspaced.go:4 contains forbidden From provenance: " + unspacedFrom + "6." + "1.4/src/Unspaced.cs",
		fmt.Sprintf("fixture/mismatched_ref.go:3 From comment = %q, want %q", from+"src/Other.cs", from+"src/Mismatched.cs"),
		"fixture/outside_ledger.go:3 has From comment outside Apache-origin ledger: " + from + "x.cs",
		"fixture/unspaced_from.go:3 has From comment outside Apache-origin ledger: " + unspacedFrom + "y.cs",
	}
	if !reflect.DeepEqual(violations, want) {
		t.Fatalf("From comment violations = %q, want %q", violations, want)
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
	case "validators/impl/client_validation_test_clients.go":
		return "validators/impl/client_validation_test_clients_test.go"
	default:
		return ledgerPath
	}
}

// apacheSplitPaths lists the additional current files split out of a single
// Apache-origin ledger row. The original file still exists, so the split file
// is an extra current path rather than a rename.
var apacheSplitPaths = map[string][]string{
	"di/inmemory.go":           {"di/dsl_inmemory.go"},
	"di/pluggable_services.go": {"di/dsl_pluggable_services.go"},
}

// currentApachePaths returns every current wicket path that carries the
// provenance of one Apache-origin ledger row: the 1:1 renamed path from
// currentApachePath followed by any files split out of it.
func currentApachePaths(ledgerPath string) []string {
	return append([]string{currentApachePath(ledgerPath)}, apacheSplitPaths[ledgerPath]...)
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
// through currentApachePaths) under root and returns the sorted current paths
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
		for _, rel := range currentApachePaths(row.Path) {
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
		"fixture/full.go":              source,
		"fixture/full_crlf.go":         strings.ReplaceAll(source, "\n", "\r\n"),
		"fixture/stripped.go":          body,
		"fixture/copyright_only.go":    lines[0] + "\n" + body,
		"fixture/non_adjacent.go":      lines[0] + "\n" + filler + lines[1] + "\n" + body,
		"fixture/past_window.go":       strings.Repeat(filler, apacheUpstreamHeaderWindow) + lines[0] + "\n" + lines[1] + "\n" + body,
		"fixture/other_class.go":       body,
		"fixture/at_window_edge.go":    strings.Repeat(filler, apacheUpstreamHeaderWindow-2) + lines[0] + "\n" + lines[1] + "\n" + body,
		"fixture/license_only.go":      lines[1] + "\n" + body,
		"fixture/reversed.go":          lines[1] + "\n" + lines[0] + "\n" + body,
		"di/dsl_core.go":               body,
		"di/inmemory.go":               source,
		"di/pluggable_services.go":     source,
		"di/dsl_pluggable_services.go": body,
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
		{Path: "di/inmemory.go", SourceClass: "B"},
		{Path: "di/pluggable_services.go", SourceClass: "B"},
		{Path: "fixture/other_class.go", SourceClass: "C"},
	}
	violations, checked := apacheOriginHeaderViolations(t, root, rows)

	want := []string{
		"di/dsl_core.go",
		"di/dsl_inmemory.go",
		"di/dsl_pluggable_services.go",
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
	if checked != 15 {
		t.Fatalf("Apache-origin header gate checked %d rows, want 15", checked)
	}
}

// unregisteredApacheHeaderFiles is the reverse of apacheOriginHeaderViolations:
// it returns the sorted paths among files (relative to root) that carry the
// upstream Apache header but are not a current path of any source class B
// ledger row mapped through currentApachePaths. Files that no longer exist are
// skipped, because the working tree may change between listing and reading.
// It also returns the number of header-bearing files it saw.
func unregisteredApacheHeaderFiles(t *testing.T, root string, files []string, rows []ledgerRow) ([]string, int) {
	t.Helper()

	registered := map[string]bool{}
	for _, row := range rows {
		if row.SourceClass != "B" {
			continue
		}
		for _, rel := range currentApachePaths(row.Path) {
			registered[rel] = true
		}
	}

	var violations []string
	withHeader := 0
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if !hasApacheUpstreamHeader(string(data)) {
			continue
		}
		withHeader++
		if !registered[rel] {
			violations = append(violations, rel)
		}
	}
	sort.Strings(violations)
	return violations, withHeader
}

func TestApacheUpstreamHeaderFilesRegisteredE2E(t *testing.T) {
	t.Parallel()

	rows := readLedgerRows(t, filepath.Join(evidenceRepositoryRoot(t), ledgerFileName))
	violations, withHeader := unregisteredApacheHeaderFiles(t, projectRoot(t), goFiles(t), rows)
	if withHeader == 0 {
		t.Fatalf("Apache upstream header reverse gate saw no header-bearing Go files")
	}
	if len(violations) > 0 {
		t.Fatalf("Go files carry the upstream Apache header but are not Apache-origin ledger paths (%d):\n%s",
			len(violations), strings.Join(violations, "\n"))
	}
}

func TestApacheUpstreamHeaderReverseGateDetectsUnregisteredE2E(t *testing.T) {
	t.Parallel()

	header := apacheUpstreamCopyrightLine + "\n" + apacheUpstreamLicenseLine + "\n"
	body := "\npackage fixture\n"
	filler := "// fixture filler\n"

	variants := map[string]string{
		"fixture/registered.go":        header + body,
		"fixture/registered_crlf.go":   strings.ReplaceAll(header+body, "\n", "\r\n"),
		"di/inmemory.go":               header + body,
		"di/dsl_inmemory.go":           header + body,
		"di/dsl_core.go":               header + body,
		"di/core.go":                   header + body,
		"fixture/unregistered.go":      header + body,
		"fixture/unregistered_crlf.go": strings.ReplaceAll(header+body, "\n", "\r\n"),
		"fixture/other_class.go":       header + body,
		"fixture/at_window_edge.go":    strings.Repeat(filler, apacheUpstreamHeaderWindow-2) + header + body,
		"fixture/plain.go":             "// Copyright 2026 Decker.\n" + body,
		"fixture/copyright_only.go":    apacheUpstreamCopyrightLine + "\n" + body,
		"fixture/license_only.go":      apacheUpstreamLicenseLine + "\n" + body,
		"fixture/non_adjacent.go":      apacheUpstreamCopyrightLine + "\n" + filler + apacheUpstreamLicenseLine + "\n" + body,
		"fixture/past_window.go":       strings.Repeat(filler, apacheUpstreamHeaderWindow) + header + body,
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

	files := []string{"fixture/absent.go"}
	for rel := range variants {
		files = append(files, rel)
	}
	rows := []ledgerRow{
		{Path: "fixture/registered.go", SourceClass: "B"},
		{Path: "fixture/registered_crlf.go", SourceClass: "B"},
		{Path: "di/inmemory.go", SourceClass: "B"},
		{Path: "di/core.go", SourceClass: "B"},
		{Path: "fixture/absent.go", SourceClass: "B"},
		{Path: "fixture/other_class.go", SourceClass: "C"},
	}
	violations, withHeader := unregisteredApacheHeaderFiles(t, root, files, rows)

	want := []string{
		"di/core.go",
		"fixture/at_window_edge.go",
		"fixture/other_class.go",
		"fixture/unregistered.go",
		"fixture/unregistered_crlf.go",
	}
	if !reflect.DeepEqual(violations, want) {
		t.Fatalf("unregistered Apache header files = %q, want %q", violations, want)
	}
	if withHeader != 10 {
		t.Fatalf("reverse gate saw %d header-bearing files, want 10", withHeader)
	}
}
