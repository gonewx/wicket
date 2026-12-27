// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const guideSection = "## 升级到契约套件 " + SuiteVersion

// TestStorageGuideNamesTheCases compares the cases the storage guide lists for
// adapter authors with those the suites run and with their grades.
func TestStorageGuideNamesTheCases(t *testing.T) {
	t.Parallel()

	guide, err := os.ReadFile("../../docs/storage-persistence-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(guide), guideSection)
	if !found {
		t.Fatalf("the storage guide has no section %q", guideSection)
	}
	section, _, _ = strings.Cut(section, "\n## ")

	suites := map[string]string{
		"授权码": "authorization-code", "refresh token": "refresh-token", "reference token": "reference-token",
		"CIBA": "backchannel", "用户同意": "user-consent", "client 注册": "client-registration",
		"密钥": "signing-key", "会话": "session", "设备码": "device-flow",
	}
	passed := map[string]string{} // the output of each suite
	name := regexp.MustCompile("`([A-Z]\\w+)`")
	listed := map[string][]string{}
	for line := range strings.Lines(section) {
		cell, ok := strings.CutPrefix(line, "| ")
		if !ok || strings.HasPrefix(cell, "用例 ") {
			continue
		}
		cell, _, _ = strings.Cut(cell, " |")
		families, _, _ := strings.Cut(cell, " `")
		for family := range strings.SplitSeq(families, "、") {
			suite, ok := suites[family]
			if !ok {
				t.Errorf("the guide names an unknown family in %q", cell)
				continue
			}
			if passed[suite] == "" {
				passed[suite], _ = runChildSuite(t, "reference-"+suite+"-with-may")
			}
			for _, match := range name.FindAllStringSubmatch(cell, -1) {
				listed[suite] = append(listed[suite], match[1])
				if !strings.Contains(passed[suite], "--- PASS: "+childEntry+"/MUST/"+match[1]+" ") {
					t.Errorf("the guide lists the required case %s of the %s suite, which does not run it", match[1], suite)
				}
			}
		}
	}
	if len(listed) != len(suites) {
		t.Errorf("the guide lists cases of %d suites, want %d", len(listed), len(suites))
	}

	// What the guide leaves out has been required before.
	known := []string{"ProofBindingRoundTrips", "ConsumedMarkRoundTrips", "AccessTokenAndProofBindingRoundTrip"}
	for suite, cases := range map[string][]string{
		"authorization-code":  requiredCases(authorizationCodeRoundTrips),
		"refresh-token":       requiredCases(refreshTokenRoundTrips),
		"reference-token":     requiredCases(referenceTokenRoundTrips),
		"device-flow":         requiredCases(deviceFlowRoundTrips),
		"backchannel":         requiredCases(backchannelRoundTrips),
		"user-consent":        requiredCases(userConsentRoundTrips),
		"client-registration": requiredCases(clientRegistrationRoundTrips),
	} {
		for _, name := range cases {
			if !slices.Contains(listed[suite], name) && !slices.Contains(known, name) {
				t.Errorf("the guide does not list the case %s of the %s suite", name, suite)
			}
		}
	}

	optional, _ := runChildSuite(t, "reference-persisted-grant-with-may")
	optional += passed["refresh-token"]
	_, options, found := strings.Cut(section, "可选用例（")
	if !found {
		t.Fatal("the guide does not list the optional cases")
	}
	options, _, _ = strings.Cut(options, "\n")
	names := name.FindAllStringSubmatch(options, -1)
	if len(names) != 4 {
		t.Errorf("the guide lists %d optional cases, want 4", len(names))
	}
	for _, match := range names {
		if !strings.Contains(optional, "--- PASS: "+childEntry+"/MAY/"+match[1]+" ") {
			t.Errorf("the guide lists the optional case %s, which no suite runs", match[1])
		}
	}
}

func requiredCases[S any](cases []roundTripCase[S]) []string {
	var names []string
	for _, c := range cases {
		if c.must {
			names = append(names, c.name)
		}
	}
	return names
}
