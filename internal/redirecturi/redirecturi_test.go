// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package redirecturi

import (
	"strings"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
)

func TestIsAbsolute(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"https://app.example/cb":          true,
		"https://app.example":             true,
		"HTTPS://app.example/cb?a=b":      true,
		"http://127.0.0.1:8080/cb":        true,
		"http://[::1]/cb":                 true,
		"com.example.app:/cb":             true,
		"com.example.app:cb":              true,
		"com.example.app://host/cb":       true,
		"urn:ietf:wg:oauth:2.0:oob":       true,
		"":                                false,
		"/cb":                             false,
		"cb":                              false,
		"//app.example/cb":                false,
		":/cb":                            false,
		"1app:/cb":                        false,
		"https:":                          false,
		"https:/cb":                       false,
		"https:///cb":                     false,
		"https:app.example":               false,
		"HTTP:/cb":                        false,
		"https://:443/cb":                 false,
		"https://app.example:port/cb":     false,
		"https://app.example/\ncb":        false,
		"https://app.example/cb#fragment": false,
		"https://app.example/cb#":         false,
		"com.example.app:/cb#":            false,
	} {
		if got := IsAbsolute(value); got != want {
			t.Errorf("IsAbsolute(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestHasUserInformation(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"https://user@app.example/cb":          true,
		"https://user:password@app.example/cb": true,
		"https://@app.example/cb":              true,
		"https://:@app.example/cb":             true,
		"HTTP://user@127.0.0.1/cb":             true,
		"https://app.example/cb":               false,
		"https://app.example/@user":            false,
		"https://app.example?a=b@c":            false,
		"myapp://user@host/cb":                 false,
		"com.example.app:/cb":                  false,
		"":                                     false,
	} {
		if got := HasUserInformation(value); got != want {
			t.Errorf("HasUserInformation(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestIsHttpBeyondLoopback(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]struct{ withLocalhost, withoutLocalhost bool }{
		"http://127.0.0.1/cb":         {false, false},
		"HTTP://127.0.0.1:8080/cb":    {false, false},
		"http://[::1]:8080/cb":        {false, false},
		"http://localhost/cb":         {false, true},
		"http://LocalHost:8080/cb":    {false, true},
		"http://localhost./cb":        {true, true},
		"http://app.localhost/cb":     {true, true},
		"http://localho%C5%BFt/cb":    {true, true},
		"http://127.0.0.2/cb":         {true, true},
		"http://[0:0:0:0:0:0:0:1]/cb": {true, true},
		"http://app.example/cb":       {true, true},
		"https://app.example/cb":      {false, false},
		"https://127.0.0.2/cb":        {false, false},
		"com.example.app:/cb":         {false, false},
		"myapp://app.example/cb":      {false, false},
	} {
		if got := IsHttpBeyondLoopback(value, true); got != want.withLocalhost {
			t.Errorf("IsHttpBeyondLoopback(%q, true) = %v, want %v", value, got, want.withLocalhost)
		}
		if got := IsHttpBeyondLoopback(value, false); got != want.withoutLocalhost {
			t.Errorf("IsHttpBeyondLoopback(%q, false) = %v, want %v", value, got, want.withoutLocalhost)
		}
	}
}

func TestHasForbiddenCharacter(t *testing.T) {
	t.Parallel()
	const forbidden = "\"<>\\^`{|}"
	for r := rune(0); r < 0x100; r++ {
		want := r <= 0x20 || r == 0x7f || strings.ContainsRune(forbidden, r)
		if got := HasForbiddenCharacter("https://app.example/" + string(r) + "cb"); got != want {
			t.Errorf("HasForbiddenCharacter with %q = %v, want %v", r, got, want)
		}
	}
	if HasForbiddenCharacter("") {
		t.Error("the empty string holds a character")
	}
}

func TestHasRefusedPrefix(t *testing.T) {
	t.Parallel()

	defaults := config_options.NewValidationOptions().InvalidRedirectUriPrefixes
	for _, value := range []string{
		"https://app.example/cb",
		"http://127.0.0.1:8080/cb",
		"http://localhost/cb",
		"com.example.app:/cb",
		"",
	} {
		if HasRefusedPrefix(value, defaults) {
			t.Errorf("HasRefusedPrefix(%q, defaults) = true, want false", value)
		}
	}
	for _, value := range []string{
		"javascript:x",
		"JAVASCRIPT:x",
		" \t javascript:x \n",
		"\x01data:x",
		"java\tscript:x",
		"ja\nva\rscript:x",
		"Data:x",
		"ftp://files.example/",
	} {
		if !HasRefusedPrefix(value, defaults) {
			t.Errorf("HasRefusedPrefix(%q, defaults) = false, want true", value)
		}
	}
	if HasRefusedPrefix("javascript:x", []string{"", ""}) {
		t.Error("an empty prefix matched")
	}
	if !HasRefusedPrefix("javascript:x", []string{"", "javascript:"}) {
		t.Error("a prefix after an empty one did not match")
	}
	if HasRefusedPrefix("javascript:x", nil) {
		t.Error("no prefix matched")
	}
}

// TestVbscriptIsAlwaysRefused: no list of the host allows it.
func TestVbscriptIsAlwaysRefused(t *testing.T) {
	t.Parallel()
	for _, prefixes := range [][]string{nil, {}, {""}, {"com.example."}, config_options.NewValidationOptions().InvalidRedirectUriPrefixes} {
		for _, value := range []string{"vbscript:msgbox(1)", "VBScript:x", " vb\tscript:x"} {
			if !HasRefusedPrefix(value, prefixes) {
				t.Errorf("HasRefusedPrefix(%q, %q) = false, want true", value, prefixes)
			}
		}
		if HasRefusedPrefix("vbscripts:/cb", prefixes) {
			t.Error("another scheme is refused")
		}
	}
}

func TestRefusedPrefixes(t *testing.T) {
	t.Parallel()
	defaults := strings.Join(config_options.NewValidationOptions().InvalidRedirectUriPrefixes, " ")
	for name, tc := range map[string]struct {
		options *config_options.ValidationOptions
		want    string
	}{
		"no options":          {nil, defaults},
		"no list":             {&config_options.ValidationOptions{}, defaults},
		"empty list":          {&config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{}}, defaults},
		"empty prefixes only": {&config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{"", ""}}, defaults},
		"list of the host":    {&config_options.ValidationOptions{InvalidRedirectUriPrefixes: []string{"http:"}}, "http:"},
	} {
		if got := strings.Join(RefusedPrefixes(tc.options), " "); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
