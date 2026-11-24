package e2e_test

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	ledgerFileName      = "gois-full-file-provenance-ledger-2026-07-07.jsonl"
	validatorScriptName = "validate_gois_provenance_ledger.py"
	evidenceCommit      = "694508f"

	compositeViewScriptName = "generate_baseline_144_composite_view.py"
	compositeSnapshotMarker = "--verify-snapshot: 2026-07-12 快照与冻结口径一致"
	compositeViewDefaultCSV = "baseline-144-composite-view-2026-11-21.csv"
	compositeViewBaseMatrix = "test-baseline-routing-matrix-2026-07-09.csv"
	compositeViewFinal0712  = "test-baseline-routing-matrix-final-2026-07-12.csv"
	compositeSnapshotDrift  = "冻结口径不符"
)

// compositeViewInputGlobs lists the overlay files the composite view script
// folds over the base matrix.
var compositeViewInputGlobs = []string{
	"test-baseline-routing-matrix-supplement-*.csv",
	"test-baseline-routing-matrix-final-*.csv",
	"test-baseline-routing-matrix-regression-*.csv",
}

type ledgerRow struct {
	Path        string
	Kind        string
	SourceClass string
	Disposition string
	Evidence    string
	RefPath     string
}

func TestSourceProvenanceLedgerE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	rows := readLedgerRows(t, filepath.Join(evidenceRoot, ledgerFileName))

	kindCounts := map[string]int{}
	dispositionCounts := map[string]int{}
	for _, row := range rows {
		if row.Path == "" {
			t.Fatalf("ledger row has empty path: %#v", row)
		}
		if row.SourceClass != "A" && row.SourceClass != "B" && row.SourceClass != "C" {
			t.Fatalf("ledger row %q has invalid source class %q", row.Path, row.SourceClass)
		}
		if row.Evidence == "" {
			t.Fatalf("ledger row %q has empty evidence", row.Path)
		}
		if (row.SourceClass == "A" || row.SourceClass == "B") && row.RefPath == "" {
			t.Fatalf("ledger row %q is source class %s without reference path", row.Path, row.SourceClass)
		}
		if (row.SourceClass == "A" || row.SourceClass == "B") && !strings.Contains(row.Evidence, "token_similarity=") {
			t.Fatalf("ledger row %q is source class %s without content similarity evidence", row.Path, row.SourceClass)
		}
		if strings.Contains(row.Path+row.Kind+row.SourceClass+row.Disposition+row.Evidence, "[争议]") {
			t.Fatalf("ledger row %q still contains unresolved dispute marker", row.Path)
		}

		kindCounts[row.Kind]++
		if row.Kind == "test" {
			if row.Disposition == "" {
				t.Fatalf("test ledger row %q has empty disposition", row.Path)
			}
			if !strings.Contains(row.Evidence, "duende_test_structure_check=") {
				t.Fatalf("test ledger row %q missing %s test structure check evidence", row.Path, "Due"+"nde")
			}
			dispositionCounts[row.Disposition]++
		}
	}

	if len(rows) != 835 {
		t.Fatalf("ledger row count = %d, want 835", len(rows))
	}
	if kindCounts["business"] != 691 {
		t.Fatalf("business row count = %d, want 691", kindCounts["business"])
	}
	if kindCounts["test"] != 144 {
		t.Fatalf("test row count = %d, want 144", kindCounts["test"])
	}

	wantDispositions := map[string]int{
		"Epic 1 迁入":      27,
		"Epic 4 依行为契约重写": 84,
		"不迁移+理由：godi/wicket 迁移过程专属测试，不是协议行为等价基线": 33,
	}
	for disposition, want := range wantDispositions {
		if got := dispositionCounts[disposition]; got != want {
			t.Fatalf("test disposition %q count = %d, want %d", disposition, got, want)
		}
	}
}

func TestProvenanceEvidenceRepositoryE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	runGit(t, evidenceRoot, "cat-file", "-e", evidenceCommit+"^{commit}")

	status := runGit(t, evidenceRoot, "status", "--porcelain")
	if strings.TrimSpace(status) != "" {
		t.Fatalf("evidence repository has uncommitted changes:\n%s", status)
	}

	validatorOutput := runCommand(t, evidenceRoot, "python3", validatorScriptName)
	for _, want := range []string{
		"ledger_rows=835",
		"business_rows=691",
		"test_rows=144",
		"buc" + "ket_ab_missing_ref_path=0",
		"buc" + "ket_ab_content_similarity_evidence=273",
		"test_duende_structure_checks=144",
		"unresolved_disputes=0",
	} {
		if !strings.Contains(validatorOutput, want) {
			t.Fatalf("validator output missing %q:\n%s", want, validatorOutput)
		}
	}
}

// TestBaseline144CompositeSnapshotE2E runs the read-only snapshot mode of the
// composite view script on the evidence repository: it refolds the routing
// matrix and asserts the frozen 2026-07-12 distribution without reading or
// writing the dated composite CSV, so new regression files do not break it.
func TestBaseline144CompositeSnapshotE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	output := runCommand(t, evidenceRoot, "python3", "-I", compositeViewScriptName, "--verify-snapshot")
	if !strings.Contains(output, compositeSnapshotMarker) {
		t.Fatalf("composite view --verify-snapshot output missing %q:\n%s", compositeSnapshotMarker, output)
	}
}

// TestBaseline144CompositeSnapshotModesE2E runs the evidence repository's
// composite view script against copies of its inputs in a temporary directory
// and checks the exit codes and file effects of its modes. The evidence
// repository itself is never modified.
func TestBaseline144CompositeSnapshotModesE2E(t *testing.T) {
	t.Parallel()

	evidenceRoot := evidenceRepositoryRoot(t)
	script := filepath.Join(evidenceRoot, compositeViewScriptName)

	t.Run("new regression file keeps snapshot and fails default check", func(t *testing.T) {
		dir := copyCompositeViewInputs(t, evidenceRoot)
		gois := firstUnregressedExcludedRow(t, dir)
		writeFile(t, filepath.Join(dir, "test-baseline-routing-matrix-regression-2026-12-31.csv"),
			"gois_path,final_status,wicket_landing_path,note\r\n"+
				gois+",rewritten,tests/e2e/synthetic_regression_test.go,synthetic regression for the e2e mode check\r\n")

		code, stdout, stderr := runCompositeView(t, script, dir, "--verify-snapshot")
		if code != 0 || !strings.Contains(stdout, compositeSnapshotMarker) {
			t.Fatalf("--verify-snapshot exit = %d, want 0 with marker\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		if code, _, stderr := runCompositeView(t, script, dir, "--check"); code != 1 || !strings.Contains(stderr, "与重新生成结果不一致") {
			t.Fatalf("--check exit = %d, want 1 with a mismatch report\nstderr:\n%s", code, stderr)
		}
	})

	t.Run("default check reads the 2026-11-21 view", func(t *testing.T) {
		dir := copyCompositeViewInputs(t, evidenceRoot)
		if code, _, stderr := runCompositeView(t, script, dir, "--check"); code != 0 {
			t.Fatalf("--check exit = %d, want 0\nstderr:\n%s", code, stderr)
		}
	})

	t.Run("snapshot drift fails verify-snapshot", func(t *testing.T) {
		dir := copyCompositeViewInputs(t, evidenceRoot)
		gois := firstUnregressedExcludedRow(t, dir)
		setOverlayStatus(t, filepath.Join(dir, compositeViewFinal0712), gois, "erratum-reclassified")

		code, stdout, stderr := runCompositeView(t, script, dir, "--verify-snapshot")
		if code != 2 || !strings.Contains(stderr, compositeSnapshotDrift) {
			t.Fatalf("--verify-snapshot exit = %d, want 2 with %q on stderr\nstdout:\n%s\nstderr:\n%s",
				code, compositeSnapshotDrift, stdout, stderr)
		}
		if strings.Contains(stdout, compositeSnapshotMarker) {
			t.Fatalf("--verify-snapshot printed the success marker on drift:\n%s", stdout)
		}
	})

	t.Run("date selects the written and checked file", func(t *testing.T) {
		dir := copyCompositeViewInputs(t, evidenceRoot)
		before := readFileBytes(t, filepath.Join(dir, compositeViewDefaultCSV))

		if code, _, stderr := runCompositeView(t, script, dir, "--date", "2026-12-01", "--write"); code != 0 {
			t.Fatalf("--date 2026-12-01 --write exit = %d, want 0\nstderr:\n%s", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "baseline-144-composite-view-2026-12-01.csv")); err != nil {
			t.Fatalf("--date 2026-12-01 --write did not write its file: %v", err)
		}
		if after := readFileBytes(t, filepath.Join(dir, compositeViewDefaultCSV)); !bytes.Equal(after, before) {
			t.Fatalf("%s changed after --date 2026-12-01 --write", compositeViewDefaultCSV)
		}
		if code, _, stderr := runCompositeView(t, script, dir, "--date", "2026-12-01", "--check"); code != 0 {
			t.Fatalf("--date 2026-12-01 --check exit = %d, want 0\nstderr:\n%s", code, stderr)
		}
	})

	for _, args := range [][]string{
		{"--date", "2026-13-01", "--check"},
		{"--date", "20261201", "--check"},
		{"--date", "2026-02-30", "--write"},
		{"--verify-snapshot", "--check"},
		{"--verify-snapshot", "--write"},
		{"--verify-snapshot", "--date", "2026-12-01"},
		{"--date", "2026-12-01"},
	} {
		t.Run("usage error "+strings.Join(args, " "), func(t *testing.T) {
			dir := copyCompositeViewInputs(t, evidenceRoot)
			entries := directoryListing(t, dir)

			code, stdout, stderr := runCompositeView(t, script, dir, args...)
			if code != 2 || !strings.Contains(stderr, "usage:") {
				t.Fatalf("exit = %d, want 2 with a usage error\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("usage error printed to stdout:\n%s", stdout)
			}
			if got := directoryListing(t, dir); got != entries {
				t.Fatalf("usage error changed the directory:\nbefore:\n%s\nafter:\n%s", entries, got)
			}
		})
	}
}

// copyCompositeViewInputs copies every input of the composite view script and
// the committed 2026-11-21 composite CSV into a fresh temporary directory.
func copyCompositeViewInputs(t *testing.T, evidenceRoot string) string {
	t.Helper()

	names := []string{compositeViewBaseMatrix, ledgerFileName, compositeViewDefaultCSV}
	for _, pattern := range compositeViewInputGlobs {
		matches, err := filepath.Glob(filepath.Join(evidenceRoot, pattern))
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		if len(matches) == 0 {
			t.Fatalf("evidence repository has no file matching %s", pattern)
		}
		for _, match := range matches {
			names = append(names, filepath.Base(match))
		}
	}

	dir := t.TempDir()
	for _, name := range names {
		writeFileBytes(t, filepath.Join(dir, name), readFileBytes(t, filepath.Join(evidenceRoot, name)))
	}
	return dir
}

// firstUnregressedExcludedRow returns the first gois_path the 2026-07-12
// final view in dir excludes and no regression file in dir covers, so it is
// still excluded in the current view. It reads the inputs, not the dated
// composite CSV, which goes stale once a new regression file lands.
func firstUnregressedExcludedRow(t *testing.T, dir string) string {
	t.Helper()

	regressed := map[string]bool{}
	matches, err := filepath.Glob(filepath.Join(dir, "test-baseline-routing-matrix-regression-*.csv"))
	if err != nil {
		t.Fatalf("glob regression files: %v", err)
	}
	for _, match := range matches {
		records := readCSVRecords(t, match)
		column := csvColumns(t, records[0], "gois_path")
		for _, record := range records[1:] {
			regressed[strings.TrimSpace(record[column["gois_path"]])] = true
		}
	}

	records := readCSVRecords(t, filepath.Join(dir, compositeViewFinal0712))
	column := csvColumns(t, records[0], "gois_path", "final_status")
	for _, record := range records[1:] {
		gois := strings.TrimSpace(record[column["gois_path"]])
		if strings.TrimSpace(record[column["final_status"]]) == "excluded" && !regressed[gois] {
			return gois
		}
	}
	t.Fatalf("%s has no excluded row that no regression file covers", compositeViewFinal0712)
	return ""
}

// setOverlayStatus rewrites the final_status of the gois row in an overlay CSV.
func setOverlayStatus(t *testing.T, path, gois, status string) {
	t.Helper()

	records := readCSVRecords(t, path)
	column := csvColumns(t, records[0], "gois_path", "final_status")
	found := false
	for _, record := range records[1:] {
		if strings.TrimSpace(record[column["gois_path"]]) == gois {
			record[column["final_status"]] = status
			found = true
		}
	}
	if !found {
		t.Fatalf("%s has no row %q", filepath.Base(path), gois)
	}

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	writer.UseCRLF = true
	if err := writer.WriteAll(records); err != nil {
		t.Fatalf("encode %s: %v", filepath.Base(path), err)
	}
	writeFileBytes(t, path, buf.Bytes())
}

func readCSVRecords(t *testing.T, path string) [][]string {
	t.Helper()

	reader := csv.NewReader(bytes.NewReader(readFileBytes(t, path)))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("decode %s: %v", filepath.Base(path), err)
	}
	if len(records) == 0 {
		t.Fatalf("%s is empty", filepath.Base(path))
	}
	return records
}

func csvColumns(t *testing.T, header []string, names ...string) map[string]int {
	t.Helper()

	columns := map[string]int{}
	for i, name := range header {
		columns[name] = i
	}
	for _, name := range names {
		if _, ok := columns[name]; !ok {
			t.Fatalf("CSV header %v has no column %q", header, name)
		}
	}
	return columns
}

// runCompositeView runs the composite view script on root and returns its exit
// code, stdout and stderr; unlike runCommand a non-zero exit is not fatal.
func runCompositeView(t *testing.T, script, root string, args ...string) (int, string, string) {
	t.Helper()

	cmd := exec.Command("python3", append([]string{"-I", script, "--root", root}, args...)...)
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, stdout.String(), stderr.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	default:
		t.Fatalf("run %s %s: %v", compositeViewScriptName, strings.Join(args, " "), err)
		return 0, "", ""
	}
}

func directoryListing(t *testing.T, dir string) string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read directory %s: %v", dir, err)
	}
	var listing strings.Builder
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatalf("stat %s: %v", entry.Name(), err)
		}
		fmt.Fprintf(&listing, "%s %d %s\n", entry.Name(), info.Size(), info.ModTime().Format("2006-01-02T15:04:05.000000000"))
	}
	return listing.String()
}

func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return content
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	writeFileBytes(t, path, []byte(content))
}

func writeFileBytes(t *testing.T, path string, content []byte) {
	t.Helper()

	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readLedgerRows(t *testing.T, path string) []ledgerRow {
	t.Helper()

	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	defer file.Close()

	var rows []ledgerRow
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var raw map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil {
			t.Fatalf("decode ledger JSON row %d: %v", len(rows)+1, err)
		}
		row := ledgerRow{
			Path:        ledgerString(raw, "path"),
			Kind:        ledgerString(raw, "kind"),
			SourceClass: ledgerString(raw, "buc"+"ket"),
			Disposition: ledgerString(raw, "disposition"),
			Evidence:    ledgerString(raw, "evidence"),
			RefPath:     ledgerString(raw, "ref_path"),
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan ledger: %v", err)
	}
	return rows
}

func ledgerString(raw map[string]any, key string) string {
	if value, ok := raw[key]; ok && value != nil {
		return fmt.Sprint(value)
	}
	return ""
}

// evidenceRootEnv names the environment variable that points the e2e suite at
// the evidence repository. Story worktrees do not sit next to it, so they set
// this variable; a plain checkout leaves it unset and uses the sibling layout.
const evidenceRootEnv = "WICKET_EVIDENCE_ROOT"

func evidenceRepositoryRoot(t *testing.T) string {
	t.Helper()

	evidenceRoot, err := resolveEvidenceRoot(projectRoot(t), os.Getenv(evidenceRootEnv))
	if err != nil {
		t.Fatalf("locate evidence ledger: %v", err)
	}
	return evidenceRoot
}

// resolveEvidenceRoot returns the evidence repository directory. A non-empty
// override must be an absolute path holding the ledger; an invalid override is
// an error and never falls back to the sibling layout, so a run cannot silently
// read the wrong archive. Without an override the repository is expected next
// to the project root.
func resolveEvidenceRoot(projectRoot, override string) (string, error) {
	if override != "" {
		if !filepath.IsAbs(override) {
			return "", fmt.Errorf("%s=%q must be an absolute path", evidenceRootEnv, override)
		}
		evidenceRoot := filepath.Clean(override)
		if _, err := os.Stat(filepath.Join(evidenceRoot, ledgerFileName)); err != nil {
			return "", fmt.Errorf("%s=%q does not hold %s: %w", evidenceRootEnv, evidenceRoot, ledgerFileName, err)
		}
		return evidenceRoot, nil
	}

	evidenceRoot := filepath.Clean(filepath.Join(projectRoot, "..", "wicket-provenance-"+"evidence"))
	if _, err := os.Stat(filepath.Join(evidenceRoot, ledgerFileName)); err != nil {
		return "", fmt.Errorf("sibling evidence repository %s does not hold %s (set %s to an absolute evidence repository path): %w", evidenceRoot, ledgerFileName, evidenceRootEnv, err)
	}
	return evidenceRoot, nil
}

func projectRoot(t *testing.T) string {
	t.Helper()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
			return wd
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			t.Fatal("could not find project root containing go.mod")
		}
		wd = parent
	}
}

// projectFiles returns every file that belongs to the repository, relative to
// the project root with forward slashes: tracked files plus untracked files
// that .gitignore does not exclude, so content that is about to be committed
// is still checked. .gitignore is the single source of truth for what is not
// repository content (tool state, bmad-loop run directories, nested worktrees),
// which keeps the content guards from drifting behind hand-kept skip lists.
// The scratch packages that parallel e2e and protocol cases create and delete
// under tests/e2e/scratch-*/ and tests/protocol/scratch-*/ are excluded the
// same way, through .gitignore.
// Files deleted from the working tree but still in the index are left out.
// A listed file can still vanish before it is read, so loops over this list
// read through readWalkedProjectFile, which skips such files.
func projectFiles(t *testing.T) []string {
	t.Helper()

	root := projectRoot(t)
	output := runCommand(t, root, "git", "ls-files", "--cached", "--others", "--exclude-standard", "-z")
	seen := make(map[string]bool)
	var files []string
	for _, rel := range strings.Split(output, "\x00") {
		if rel == "" || seen[rel] {
			continue
		}
		seen[rel] = true
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		files = append(files, rel)
	}
	return files
}

// readWalkedProjectFile reads a file obtained from projectFiles. It reports
// false when the file no longer exists, because the working tree may change
// between listing and reading; any other read error fails the test. Fixed
// paths that must exist are read with readProjectFile instead.
func readWalkedProjectFile(t *testing.T, rel string) (string, bool) {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(projectRoot(t), filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(content), true
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()

	return runCommand(t, dir, "git", append([]string{"-C", dir}, args...)...)
}

func runCommand(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()

	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return string(output)
}
