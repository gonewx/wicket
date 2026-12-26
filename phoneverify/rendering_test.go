// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package phoneverify

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
)

// renderingFlags are combinations of flags, width and precision put before every
// verb.
var renderingFlags = []string{"", "+", "#", "-", " ", "0", "+#", "# ", "200", "-200", ".200"}

// allVerbs returns the printable ASCII characters fmt reads as a verb, those it
// does not know included.
func allVerbs() []rune {
	var verbs []rune
	for verb := '!'; verb <= '~'; verb++ {
		if !strings.ContainsRune("+-#.*[%0123456789", verb) {
			verbs = append(verbs, verb)
		}
	}
	return verbs
}

// configVerbs are allVerbs without %p and %w. fmt takes these two for misused on
// a configuration and prints its fields without calling any method, which this
// package cannot prevent.
func configVerbs() []rune {
	var verbs []rune
	for _, verb := range allVerbs() {
		if verb != 'p' && verb != 'w' {
			verbs = append(verbs, verb)
		}
	}
	return verbs
}

// secretForms are the forms in which a rendering can show the secret.
func secretForms() []string {
	quoted, _ := json.Marshal(testSecret)
	return []string{
		testSecret, url.QueryEscape(testSecret), strings.Trim(string(quoted), "\""),
		hex.EncodeToString([]byte(testSecret)), fmt.Sprintf("%X", testSecret),
		fmt.Sprintf("% x", testSecret), fmt.Sprintf("% X", testSecret),
		fmt.Sprintf("%# x", testSecret), fmt.Sprintf("%# X", testSecret),
	}
}

func expectNoSecret(t *testing.T, how, text string) bool {
	t.Helper()
	for _, form := range secretForms() {
		if strings.Contains(text, form) {
			t.Errorf("%s shows the secret: %s", how, text)
			return false
		}
	}
	return true
}

// expectVerbsHideTheSecret formats value with every one of verbs and flags and
// reports the first that shows the secret.
func expectVerbsHideTheSecret(t *testing.T, value any, verbs []rune) {
	t.Helper()
	for _, verb := range verbs {
		for _, flags := range renderingFlags {
			format := "%" + flags + string(verb)
			if !expectNoSecret(t, format, fmt.Sprintf(format, value)) {
				return
			}
		}
	}
}

// expectEncodersHideTheSecret writes value with encoding/json and the two
// handlers of slog.
func expectEncodersHideTheSecret(t *testing.T, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	expectNoSecret(t, "encoding/json", string(encoded))

	var text, structured bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("got", "value", value)
	slog.New(slog.NewJSONHandler(&structured, nil)).Info("got", "value", value)
	expectNoSecret(t, "slog text", text.String())
	expectNoSecret(t, "slog JSON", structured.String())
}

// TestNoRenderingRevealsTheSecret leaves out what the package cannot prevent:
// the verbs %p and %w on a configuration, see configVerbs, and a configuration
// in an unexported field, on which fmt calls no method.
func TestNoRenderingRevealsTheSecret(t *testing.T) {
	t.Parallel()

	cfg := testConfig("https://phone.example.com")
	built, err := NewVerifier(cfg)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	configs := map[string]any{
		"value":             cfg,
		"pointer":           &cfg,
		"slice":             []PhoneAuthConfig{cfg},
		"slice of pointers": []*PhoneAuthConfig{&cfg},
		"map":               map[string]PhoneAuthConfig{"a": cfg},
		"exported field":    struct{ Login PhoneAuthConfig }{cfg},
		"exported pointer":  struct{ Login *PhoneAuthConfig }{&cfg},
	}
	for name, value := range configs {
		t.Run("configuration, "+name, func(t *testing.T) {
			t.Parallel()
			expectVerbsHideTheSecret(t, value, configVerbs())
			expectEncodersHideTheSecret(t, value)
		})
	}

	type service struct{ login Verifier }
	type server struct{ service service }
	verifiers := map[string]any{
		"itself":                  built,
		"slice":                   []Verifier{built},
		"exported field":          struct{ Login Verifier }{built},
		"unexported field":        service{built},
		"pointer to the struct":   &service{built},
		"unexported field, twice": server{service{built}},
		"field of its own type":   struct{ login *verifier }{built.(*verifier)},
		"unexported slice":        struct{ logins []Verifier }{[]Verifier{built}},
		"unexported map":          struct{ logins map[string]Verifier }{map[string]Verifier{"a": built}},
	}
	for name, value := range verifiers {
		t.Run("verifier, "+name, func(t *testing.T) {
			t.Parallel()
			expectVerbsHideTheSecret(t, value, allVerbs())
			misused := "login: %w" // a variable, since vet refuses the constant
			expectNoSecret(t, "%w", fmt.Errorf(misused, value).Error())
			expectEncodersHideTheSecret(t, value)
		})
	}

	t.Run("readable renderings", func(t *testing.T) {
		t.Parallel()
		for _, format := range []string{"%v", "%+v", "%s", "%#v"} {
			if got := fmt.Sprintf(format, cfg); got != cfg.String() {
				t.Errorf("%s of the configuration = %s, want %s", format, got, cfg.String())
			}
			if got, want := fmt.Sprintf(format, built), built.(*verifier).String(); got != want {
				t.Errorf("%s of the verifier = %s, want %s", format, got, want)
			}
		}
		for _, value := range []any{cfg, built} {
			for _, format := range []string{"%v", "%d", "%t"} {
				if got := fmt.Sprintf(format, value); !strings.Contains(got, redactionPlaceholder) {
					t.Errorf("%s of %T = %s, which does not mark the secret", format, value, got)
				}
			}
		}
		var none *PhoneAuthConfig
		if got := fmt.Sprintf("%v", none); got != "<nil>" {
			t.Errorf("%%v of a nil configuration = %s, want <nil>", got)
		}
	})
}

const hostText = "text of the host"

type stringerWithEmbeddedConfig struct{ PhoneAuthConfig }

func (stringerWithEmbeddedConfig) String() string { return hostText }

type errorWithEmbeddedConfig struct{ PhoneAuthConfig }

func (errorWithEmbeddedConfig) Error() string { return hostText }

type formatterWithEmbeddedConfig struct{ PhoneAuthConfig }

func (formatterWithEmbeddedConfig) Error() string { return hostText }

func (e formatterWithEmbeddedConfig) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), e.Error())
}

type errorWithNamedConfig struct{ Config PhoneAuthConfig }

func (errorWithNamedConfig) Error() string { return hostText }

// TestEmbeddedConfigDoesNotRevealTheSecret covers types of a host that embed the
// configuration, whose Format method they then have too. fmt prefers it to a
// String or Error method of the type.
func TestEmbeddedConfigDoesNotRevealTheSecret(t *testing.T) {
	t.Parallel()

	cfg := testConfig("https://phone.example.com")
	for name, value := range map[string]any{
		"with String": stringerWithEmbeddedConfig{cfg},
		"with Error":  errorWithEmbeddedConfig{cfg},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			expectVerbsHideTheSecret(t, value, configVerbs())
			expectEncodersHideTheSecret(t, value)
			for _, format := range []string{"%v", "%s"} {
				if got := fmt.Sprintf(format, value); got != cfg.String() {
					t.Errorf("%s = %s, want %s", format, got, cfg.String())
				}
			}
		})
	}

	t.Run("wrapped", func(t *testing.T) {
		t.Parallel()
		cause := errorWithEmbeddedConfig{cfg}
		wrapped := fmt.Errorf("login: %w", cause)
		expectNoSecret(t, "%w", wrapped.Error())
		if cause.Error() != hostText || !errors.As(wrapped, &errorWithEmbeddedConfig{}) {
			t.Errorf("the cause of %v is lost", wrapped)
		}
	})

	for name, value := range map[string]error{
		"with Format":            formatterWithEmbeddedConfig{cfg},
		"named, not embedded":    errorWithNamedConfig{cfg},
		"pointer, with Format":   &formatterWithEmbeddedConfig{cfg},
		"pointer, named instead": &errorWithNamedConfig{cfg},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, got := range []string{fmt.Sprintf("%v", value), fmt.Sprintf("%s", value)} {
				if got != hostText {
					t.Errorf("rendering = %s, want %s", got, hostText)
				}
			}
			if got, want := fmt.Errorf("login: %w", value).Error(), "login: "+hostText; got != want {
				t.Errorf("wrapped = %s, want %s", got, want)
			}
			expectVerbsHideTheSecret(t, value, configVerbs())
		})
	}
}
