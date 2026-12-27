// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package sessionstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	vectorSession = strings.Repeat("0123456789ABCDEF", 4)
	vectorSalt    = "000102030405060708090a0b0c0d0e0f"
)

const vectorBrowserState = "JZWCdnVsSRoSOIm7RLsd9C4anzP9HgvRIZ3xnN2u-kQ"

// The expected values were computed outside this package. The page script is
// held to the same ones.
func TestSessionStateVectors(t *testing.T) {
	t.Parallel()

	salt, err := hex.DecodeString(vectorSalt)
	require.NoError(t, err)
	require.Equal(t, vectorBrowserState, BrowserState(vectorSession))
	for name, tc := range map[string]struct {
		clientID    string
		redirectURI string
		want        string
	}{
		"plain":                  {"web", "https://rp.example/callback", "Yor_1GJfDt_aLr30rXEnY-UEo1XMFaztoxwK3HdKDTc"},
		"client id with a space": {"client one", "https://rp.example:8443/callback", "W_5HVh9kybgQJmhtTS7f--rL_gxKbChhEJJqIA-kmx8"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := newValue(bytes.NewReader(salt), tc.clientID, tc.redirectURI, vectorSession)
			require.Equal(t, tc.want+"."+vectorSalt, got)
		})
	}
}

func TestSessionStateIsSaltedAnew(t *testing.T) {
	t.Parallel()

	format := regexp.MustCompile(`^[A-Za-z0-9_-]{43}\.[0-9a-f]{32}$`)
	first := New("web", "https://rp.example/callback", vectorSession)
	second := New("web", "https://rp.example/callback", vectorSession)
	require.Regexp(t, format, first)
	require.Regexp(t, format, second)
	require.NotEqual(t, first, second)
	_, salt, _ := strings.Cut(first, ".")
	_, other, _ := strings.Cut(second, ".")
	require.NotEqual(t, salt, other)
}

// The origin is the one a browser gives for the page at the redirect URI. No
// value is issued where the two cannot agree.
func TestSessionStateOrigin(t *testing.T) {
	t.Parallel()

	for redirectURI, want := range map[string]string{
		"https://rp.example/callback":      "https://rp.example",
		"https://RP.Example:443/cb":        "https://rp.example",
		"HTTPS://rp.example/cb":            "https://rp.example",
		"http://rp.example:80/cb":          "http://rp.example",
		"http://rp.example:443/cb":         "http://rp.example:443",
		"https://rp.example:80/cb":         "https://rp.example:80",
		"https://rp.example:8443/cb?a=b":   "https://rp.example:8443",
		"https://rp.example:/cb":           "https://rp.example",
		"http://127.0.0.1:3000/cb":         "http://127.0.0.1:3000",
		"http://[::1]:3000/cb":             "http://[::1]:3000",
		"http://[::1]:80/cb":               "http://[::1]",
		"https://xn--bcher-kva.example/cb": "https://xn--bcher-kva.example",
		"https://bücher.example/cb":        "",
		"https://b%C3%BCcher.example/cb":   "",
		"com.example.app:/callback":        "",
		"com.example.app:callback":         "",
		"/callback":                        "",
		"https://rp.example:port/cb":       "",
	} {
		t.Run(redirectURI, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, want, originOf(redirectURI))
			value := New("web", redirectURI, vectorSession)
			if want == "" {
				require.Empty(t, value)
				return
			}
			hash, salt, ok := strings.Cut(value, ".")
			require.True(t, ok)
			sum := sha256.Sum256([]byte("web " + want + " " + vectorBrowserState + " " + salt))
			require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), hash)
		})
	}
}

func TestSessionStateIsEmptyWithoutRandom(t *testing.T) {
	t.Parallel()

	for name, random := range map[string]io.Reader{
		"failing": failingReader{},
		"short":   bytes.NewReader(make([]byte, 15)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Empty(t, newValue(random, "web", "https://rp.example/callback", vectorSession))
		})
	}
}

func TestLoggableID(t *testing.T) {
	for id, want := range map[string]string{"": "", "abcdef": "", "abcdefg": "abcdef", "0123456789abcdef": "012345"} {
		if got := LoggableID(id); got != want {
			t.Errorf("LoggableID(%q) = %q, want %q", id, got, want)
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no random source") }
