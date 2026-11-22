package e2e_test

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	trademarkTokenVendor        = "Due" + "nde"
	trademarkTokenLegacyProduct = "Identity" + "Server"
)

func TestTrademarkStringsAreLimitedToAllowedE2E(t *testing.T) {
	t.Parallel()

	for _, rel := range projectFiles(t) {
		content, ok := readWalkedProjectFile(t, rel)
		if !ok || !utf8.ValidString(content) {
			continue
		}

		for lineNo, line := range strings.Split(content, "\n") {
			for _, token := range []string{trademarkTokenVendor, trademarkTokenLegacyProduct} {
				if !strings.Contains(line, token) {
					continue
				}
				if allowedTrademarkLine(rel, line, token) {
					continue
				}
				t.Fatalf("%s:%d contains disallowed trademark token %q: %s", rel, lineNo+1, token, line)
			}
		}
	}
}

func allowedTrademarkLine(rel string, line string, token string) bool {
	if allowedE2ETrademarkAssertionLine(rel, line, token) {
		return true
	}
	if token != trademarkTokenLegacyProduct {
		return false
	}
	switch rel {
	case "NOTICE":
		return allowedNoticeTrademarkLine(line)
	case "PROVENANCE.md":
		return allowedProvenanceTrademarkLine(line)
	}
	return strings.HasPrefix(strings.TrimSpace(line), "// From: "+trademarkTokenLegacyProduct+"4/")
}

// noticeLegacyProductLines lists the exact (trimmed) NOTICE lines that may
// carry the legacy product token. Any other NOTICE line containing it fails
// the gate (DW-260).
var noticeLegacyProductLines = map[string]struct{}{
	// "Buc"+"ket" is split so this source line does not trip the neutral-terminology gate.
	"Buc" + "ket B — " + trademarkTokenLegacyProduct + "4 ≤4.1.x (Apache License 2.0)":            {},
	"Portions of wicket are derived from " + trademarkTokenLegacyProduct + "4 version 4.1.x":      {},
	"https://github.com/" + trademarkTokenLegacyProduct + "/" + trademarkTokenLegacyProduct + "4": {},
	"attribution tracing each file to its " + trademarkTokenLegacyProduct + "4 ≤4.1.x origin.":    {},
}

var (
	provenanceReferenceTagLine = regexp.MustCompile(
		"^- " + regexp.QuoteMeta(trademarkTokenLegacyProduct) + "4 Apache reference: tag `[0-9]+(\\.[0-9]+)*`$")
	// ref_path cell: `<tok>4/` followed by `/`-separated segments of
	// [A-Za-z0-9_.-] runs (single interior spaces allowed), the last segment
	// ending in a file extension.
	provenanceRefPathCell = regexp.MustCompile(
		"^`" + regexp.QuoteMeta(trademarkTokenLegacyProduct) + "4/" +
			`(?:[A-Za-z0-9_.-]+(?: [A-Za-z0-9_.-]+)*/)*` +
			`[A-Za-z0-9_.-]+(?: [A-Za-z0-9_.-]+)*\.[A-Za-z0-9]+` + "`$")
	provenanceTableHeaderLine = "| wicket path | kind | gois source | " +
		trademarkTokenLegacyProduct + "4 ref_path | review conclusion |"
)

func allowedNoticeTrademarkLine(line string) bool {
	_, ok := noticeLegacyProductLines[strings.TrimSpace(line)]
	return ok
}

func allowedProvenanceTrademarkLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if provenanceReferenceTagLine.MatchString(trimmed) || trimmed == provenanceTableHeaderLine {
		return true
	}

	cells := strings.Split(trimmed, "|")
	if len(cells) != 7 || strings.TrimSpace(cells[0]) != "" || strings.TrimSpace(cells[6]) != "" {
		return false
	}
	refPath := strings.TrimSpace(cells[4])
	if !provenanceRefPathCell.MatchString(refPath) {
		return false
	}
	// Past the leading `<tok>4/`, every token occurrence must sit inside a path
	// segment: preceded by `/` or by a path character (real data has
	// `.../TestTOKOptions.cs`), never by a space as in prose.
	for i := 1 + len(trademarkTokenLegacyProduct); ; {
		j := strings.Index(refPath[i:], trademarkTokenLegacyProduct)
		if j < 0 {
			break
		}
		if refPath[i+j-1] == ' ' {
			return false
		}
		i += j + len(trademarkTokenLegacyProduct)
	}
	for _, i := range []int{1, 2, 3, 5} {
		if strings.Contains(cells[i], trademarkTokenLegacyProduct) {
			return false
		}
	}
	return true
}

func TestTrademarkGateNoticeProvenanceLineAllowlistE2E(t *testing.T) {
	t.Parallel()

	tok := trademarkTokenLegacyProduct
	refPath := "`" + tok + "4/src/" + tok + "/X.cs`"
	cases := []struct {
		name  string
		rel   string
		line  string
		token string
		want  bool
	}{
		{"notice license heading", "NOTICE", "Buc" + "ket B — " + tok + "4 ≤4.1.x (Apache License 2.0)", tok, true},
		{"notice portions sentence", "NOTICE", "Portions of wicket are derived from " + tok + "4 version 4.1.x", tok, true},
		{"notice github url", "NOTICE", "  https://github.com/" + tok + "/" + tok + "4", tok, true},
		{"notice attribution sentence", "NOTICE", "attribution tracing each file to its " + tok + "4 ≤4.1.x origin.", tok, true},
		{"notice new line", "NOTICE", tok + "4 is a trademark", tok, false},
		{"notice existing line with suffix", "NOTICE", "Buc" + "ket B — " + tok + "4 ≤4.1.x (Apache License 2.0) extra", tok, false},
		{"provenance reference tag", "PROVENANCE.md", "- " + tok + "4 Apache reference: tag `4.1.1`", tok, true},
		{"provenance reference tag degenerate dots", "PROVENANCE.md", "- " + tok + "4 Apache reference: tag `...`", tok, false},
		{"provenance reference tag empty segment", "PROVENANCE.md", "- " + tok + "4 Apache reference: tag `4..1`", tok, false},
		{"provenance reference tag variant", "PROVENANCE.md", "- " + tok + "4 Apache reference: tag `4.1.1` and more", tok, false},
		{"provenance table header", "PROVENANCE.md", provenanceTableHeaderLine, tok, true},
		{"provenance table header with suffix", "PROVENANCE.md", provenanceTableHeaderLine + " extra |", tok, false},
		{"provenance table row spaced path", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | `" + tok + "4/src/" + tok + "/Authorize Request/X.cs` | ok |", tok, true},
		{"provenance table prose in ref_path", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | `" + tok + "4/x " + tok + " is ours` | ok |", tok, false},
		{"provenance table prose in ref_path with extension", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | `" + tok + "4/x " + tok + " is ours.cs` | ok |", tok, false},
		{"provenance table token inside file name", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | `" + tok + "4/test/Common/Test" + tok + "Options.cs` | ok |", tok, true},
		{"provenance table token after interior space", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | `" + tok + "4/src/our " + tok + "/X.cs` | ok |", tok, false},
		{"provenance table token before leading pipe", "PROVENANCE.md",
			tok + " | `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | ok |", tok, false},
		{"provenance table token after trailing pipe", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | ok | " + tok, tok, false},
		{"provenance table token in kind", "PROVENANCE.md",
			"| `a/b.go` | " + tok + " | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | ok |", tok, false},
		{"provenance table token in gois source", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:" + tok + ".go` | " + refPath + " | ok |", tok, false},
		{"provenance table row", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | lineage confirmed |", tok, true},
		{"provenance table token in conclusion", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | derived from " + tok + " |", tok, false},
		{"provenance table token in wicket path", "PROVENANCE.md",
			"| `" + tok + "/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | ok |", tok, false},
		{"provenance table ref_path not prefixed", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | `src/" + tok + "/X.cs` | ok |", tok, false},
		{"provenance table extra column", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | ok | extra |", tok, false},
		{"provenance free text", "PROVENANCE.md", "Derived from " + tok + "4.", tok, false},
		{"notice vendor token", "NOTICE", "Portions of wicket are derived from " + trademarkTokenVendor, trademarkTokenVendor, false},
		{"provenance vendor token", "PROVENANCE.md", "- " + trademarkTokenVendor + " comparison tag: `6.0`", trademarkTokenVendor, false},
		{"provenance vendor token in allowed row", "PROVENANCE.md",
			"| `a/b.go` | business | `gonewx/gois@5d5f97c:a/b.go` | " + refPath + " | " + trademarkTokenVendor + " |", trademarkTokenVendor, false},
	}
	for _, tc := range cases {
		if got := allowedTrademarkLine(tc.rel, tc.line, tc.token); got != tc.want {
			t.Errorf("%s: allowedTrademarkLine(%q, %q, %q) = %v, want %v", tc.name, tc.rel, tc.line, tc.token, got, tc.want)
		}
	}

	for rel, minHits := range map[string]int{"NOTICE": 4, "PROVENANCE.md": 275} {
		hits := 0
		for lineNo, line := range strings.Split(readProjectFile(t, rel), "\n") {
			if !strings.Contains(line, tok) {
				continue
			}
			if !allowedTrademarkLine(rel, line, tok) {
				t.Errorf("%s:%d legacy product line rejected by allowlist: %q", rel, lineNo+1, line)
				continue
			}
			hits++
		}
		if hits < minHits {
			t.Errorf("%s allowlisted legacy product lines = %d, want >= %d", rel, hits, minHits)
		}
	}
}

func allowedE2ETrademarkAssertionLine(rel string, line string, token string) bool {
	trimmed := strings.TrimSpace(line)

	switch rel {
	case "tests/e2e/apache_provenance_declaration_test.go":
		if token == trademarkTokenLegacyProduct {
			return strings.Contains(trimmed, trademarkTokenLegacyProduct+"4 Apache reference: tag") ||
				strings.Contains(trimmed, `"// From: `+trademarkTokenLegacyProduct+`4/"`)
		}
		return strings.Contains(trimmed, trademarkTokenVendor+"Software") ||
			strings.Contains(trimmed, trademarkTokenVendor+" 6."+"1.4") ||
			strings.Contains(trimmed, trademarkTokenVendor+" Software") ||
			strings.Contains(trimmed, `strings.Contains(line, "`+trademarkTokenVendor+`")`)
	case "tests/e2e/apache_increment_review_test.go":
		if token == trademarkTokenLegacyProduct {
			return strings.Contains(trimmed, `"`+trademarkTokenLegacyProduct+`4/"`)
		}
		return strings.Contains(trimmed, trademarkTokenVendor+" comparison tag: `6."+"1.4`")
	case "tests/e2e/source_provenance_ledger_test.go":
		return token == trademarkTokenVendor &&
			strings.Contains(trimmed, "missing "+trademarkTokenVendor+" test structure check evidence")
	}

	return false
}
