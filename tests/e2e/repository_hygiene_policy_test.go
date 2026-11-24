package e2e_test

import (
	"bytes"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

type forbiddenRepositoryText struct {
	name  string
	value string
}

type forbiddenRepositoryPattern struct {
	name    string
	pattern *regexp.Regexp
}

func TestRepositoryTrackedContentUsesNeutralTerminologyE2E(t *testing.T) {
	t.Parallel()

	forbiddenTexts := []forbiddenRepositoryText{
		{name: "clean" + "-room", value: "clean" + "-room"},
		{name: "Clean" + "Room", value: "Clean" + "Room"},
		{name: "buc" + "ket", value: "buc" + "ket"},
		{name: "Buc" + "ket", value: "Buc" + "ket"},
		{name: "wicket-provenance-" + "evidence", value: "wicket-provenance-" + "evidence"},
		{name: "Chinese isolation term", value: "\u51c0\u5ba4"},
		{name: "Chinese class A term", value: "\u6876 A"},
		{name: "Chinese class B term", value: "\u6876 B"},
		{name: "Chinese class C term", value: "\u6876 C"},
	}
	forbiddenPatterns := []forbiddenRepositoryPattern{
		{name: "story" + "-number", pattern: regexp.MustCompile("story" + "-[0-9]")},
		{name: "Story" + " number", pattern: regexp.MustCompile("Story" + " [0-9]")},
	}

	walkRepositoryTextFiles(t, func(rel string, content string) {
		for lineNo, line := range strings.Split(content, "\n") {
			for _, forbidden := range forbiddenTexts {
				if strings.Contains(line, forbidden.value) {
					t.Fatalf("%s:%d contains non-neutral repository term %q: %s", rel, lineNo+1, forbidden.name, line)
				}
			}
			for _, forbidden := range forbiddenPatterns {
				if forbidden.pattern.MatchString(line) {
					t.Fatalf("%s:%d contains non-neutral repository pattern %q: %s", rel, lineNo+1, forbidden.name, line)
				}
			}
		}
	})
}

func TestGoSourcesAvoidExternalContactMarkersE2E(t *testing.T) {
	t.Parallel()

	forbiddenTexts := []forbiddenRepositoryText{
		{name: "vendor name", value: "Due" + "nde"},
		{name: "vendor company", value: "Due" + "ndeSoftware"},
		{name: "vendor version", value: "6." + "1.4"},
		{name: "derived phrasing", value: "Based " + "on"},
		{name: "port phrasing", value: "Ported " + "from"},
	}

	for _, rel := range goFiles(t) {
		content, ok := readWalkedProjectFile(t, rel)
		if !ok {
			continue
		}
		for lineNo, line := range strings.Split(content, "\n") {
			for _, forbidden := range forbiddenTexts {
				if strings.Contains(line, forbidden.value) {
					t.Fatalf("%s:%d contains source contact marker %q: %s", rel, lineNo+1, forbidden.name, line)
				}
			}
			if strings.Contains(line, "// From:") &&
				(strings.Contains(line, "Due"+"nde") || strings.Contains(line, "6."+"1.4") || strings.Contains(line, "v5")) {
				t.Fatalf("%s:%d contains forbidden source annotation: %s", rel, lineNo+1, line)
			}
		}
	}
}

// commitMessageGateBaseRevision is the exclusive lower bound of the commit
// message gate: only commits in <base>..HEAD are checked. Historical commits
// reachable from the base are exempt because main history is never rewritten.
// The base was first chosen after merge 26fa0ff so that 70a3609 and 26fa0ff,
// whose messages carry the class b file slug, and older commits with
// story-number wording (for example 03ce9bb and b08205a) stay exempt.
// Per the owner ruling of 2026-11-23 (DW-501; DW-507 is the same failure),
// the base was then raised to e21464b, the main tip at the time the ruling
// was applied, so that sweep afd09fe and its merge a3bb113 are exempt as
// well: their bmad-loop generated messages carry the hyphenated "clean" plus
// "room" isolation term from a bundle name. A scan of 636cde3..e21464b found
// only those two commits matching, and the ruling asked for the latest main
// commit containing them, so e21464b was used rather than the ruling's example
// b92c0ab (b92c0ab..e21464b was clean). Every commit after this base is still
// checked. The base must be reachable, so shallow clones fail the gate
// instead of skipping.
const commitMessageGateBaseRevision = "e21464bc32a6e0b3553e9fb057bd3505465f795e"

var forbiddenCommitMessageTexts = []forbiddenRepositoryText{
	{name: "class a file slug", value: "buc" + "ket-a"},
	{name: "class b file slug", value: "buc" + "ket-b"},
	{name: "class c file slug", value: "buc" + "ket-c"},
	{name: "clean" + "-room", value: "clean" + "-room"},
	{name: "legacy review file slug", value: "gois-full-file-provenance-review"},
	{name: "trademark cleanup file slug", value: "trademark-string-cleanup"},
	{name: "correction provenance file slug", value: "provenance-from-correction"},
}

var forbiddenCommitMessagePatterns = []forbiddenRepositoryPattern{
	{name: "story" + " number", pattern: regexp.MustCompile("(?i)\\b" + "story" + "[ -]?[0-9]")},
}

func TestCommitMessagesUseNeutralTerminologyE2E(t *testing.T) {
	t.Parallel()

	log, err := commitMessagesSince(projectRoot(t), commitMessageGateBaseRevision)
	if err != nil {
		t.Fatalf("%v", err)
	}

	for lineNo, line := range strings.Split(log, "\n") {
		if name, ok := forbiddenCommitMessageTerm(line); ok {
			t.Fatalf("git log line %d contains non-neutral commit message term %q: %s", lineNo+1, name, line)
		}
	}
}

func TestForbiddenCommitMessageTermE2E(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		line     string
		wantName string
		wantHit  bool
	}{
		{name: "lowercase space number", line: "fix: " + "story" + " 9-8 follow-up", wantName: "story" + " number", wantHit: true},
		{name: "lowercase hyphen number", line: "sweep " + "story" + "-9 leftovers", wantName: "story" + " number", wantHit: true},
		{name: "capitalized adjacent number", line: "Sto" + "ry12 cleanup", wantName: "story" + " number", wantHit: true},
		{name: "class b file slug", line: "Merge dw-apache-" + "buc" + "ket-b-header-gate", wantName: "class b file slug", wantHit: true},
		{name: "isolation term in bmad-loop merge", line: "Merge bmad-loop/20261123-143229-a345/dw-" + "clean" + "-room" + "-11-2-salvage into main (bmad-loop)", wantName: "clean" + "-room", wantHit: true},
		{name: "hyphen prefixed term", line: "sweep dw-" + "story" + "-3", wantName: "story" + " number", wantHit: true},
		{name: "underscore joined term", line: "fix_" + "story" + "1", wantHit: false},
		{name: "word ending in the term before a number", line: "rewrite hi" + "story" + " 2", wantHit: false},
		{name: "neutral line", line: "sweep dw-hygiene-gate: DW-258 via bmad-loop", wantHit: false},
		{name: "empty line", line: "", wantHit: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gotName, gotHit := forbiddenCommitMessageTerm(tt.line)
			if gotHit != tt.wantHit || gotName != tt.wantName {
				t.Fatalf("forbiddenCommitMessageTerm(%q) = (%q, %v), want (%q, %v)", tt.line, gotName, gotHit, tt.wantName, tt.wantHit)
			}
		})
	}
}

func TestCommitMessagesSinceMissingBaseFailsE2E(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	commitEmptyForGate(t, dir, "neutral commit")

	missingBase := strings.Repeat("0", 39) + "1"
	if _, err := commitMessagesSince(dir, missingBase); err == nil {
		t.Fatalf("commitMessagesSince with unreachable base %s returned nil error", missingBase)
	}
}

func TestCommitMessagesSinceReturnsOnlyCommitsAfterBaseE2E(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	commitEmptyForGate(t, dir, "old marker")
	base := strings.TrimSpace(runGit(t, dir, "rev-parse", "HEAD"))
	commitEmptyForGate(t, dir, "new marker")

	log, err := commitMessagesSince(dir, base)
	if err != nil {
		t.Fatalf("commitMessagesSince(%s): %v", base, err)
	}
	if !strings.Contains(log, "new marker") {
		t.Fatalf("commitMessagesSince(%s) = %q, want it to contain %q", base, log, "new marker")
	}
	if strings.Contains(log, "old marker") {
		t.Fatalf("commitMessagesSince(%s) = %q, want it to exclude %q", base, log, "old marker")
	}
}

func commitEmptyForGate(t *testing.T, dir string, message string) {
	t.Helper()

	runGit(t, dir, "-c", "user.name=gate", "-c", "user.email=gate@example.invalid", "-c", "commit.gpgsign=false",
		"commit", "-q", "--no-verify", "--allow-empty", "-m", message)
}

// forbiddenCommitMessageTerm reports the first forbidden commit message term
// found in line, if any.
func forbiddenCommitMessageTerm(line string) (string, bool) {
	for _, forbidden := range forbiddenCommitMessageTexts {
		if strings.Contains(line, forbidden.value) {
			return forbidden.name, true
		}
	}
	for _, forbidden := range forbiddenCommitMessagePatterns {
		if forbidden.pattern.MatchString(line) {
			return forbidden.name, true
		}
	}
	return "", false
}

// commitMessagesSince returns the bodies of commits in base..HEAD of the
// repository at dir. It fails when base is not reachable.
func commitMessagesSince(dir string, base string) (string, error) {
	args := []string{"-C", dir, "log", "--format=%B", base + "..HEAD"}
	cmd := exec.Command("git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s failed: %w\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return string(output), nil
}

func TestToolStateDirectoriesStayIgnoredE2E(t *testing.T) {
	t.Parallel()

	gitignore := readProjectFile(t, ".gitignore")
	for _, want := range []string{".cursor/", ".codegraph/"} {
		if !containsLine(gitignore, want) {
			t.Fatalf(".gitignore missing %s", want)
		}
	}
}

func walkRepositoryTextFiles(t *testing.T, visit func(rel string, content string)) {
	t.Helper()

	for _, rel := range projectFiles(t) {
		switch rel {
		case "PROVENANCE.md", "NOTICE", "LICENSE":
			continue
		}

		content, ok := readWalkedProjectFile(t, rel)
		if !ok || !utf8.ValidString(content) {
			continue
		}

		visit(rel, content)
	}
}

func containsLine(content string, want string) bool {
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
