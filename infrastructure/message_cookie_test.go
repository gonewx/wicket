// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package infrastructure

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dp"
	models_messages "github.com/gonewx/wicket/models/messages"
	"github.com/stretchr/testify/require"
)

type stubServerUrls struct {
	basePath string
}

func (s stubServerUrls) Origin() string                       { return "" }
func (s stubServerUrls) BasePath() string                     { return s.basePath }
func (s stubServerUrls) BaseUrl() string                      { return "" }
func (s stubServerUrls) GetWicketRelativeUrl(p string) string { return p }

func TestMessageCookie_cookiePath(t *testing.T) {
	cases := []struct {
		name     string
		basePath string
		expected string
	}{
		{name: "empty", basePath: "", expected: "/"},
		{name: "root", basePath: "/", expected: "/"},
		{name: "nested", basePath: "/identity/", expected: "/identity"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &MessageCookie[string]{urls: stubServerUrls{basePath: c.basePath}}
			require.Equal(t, c.expected, m.cookiePath())
		})
	}
}

// encodingProtector encodes payloads into cookie-safe values without
// protecting them.
type encodingProtector struct{}

func (encodingProtector) Create(string) dp.DataProtector { return encodingProtector{} }
func (encodingProtector) Protect(b []byte) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString(b))
}
func (encodingProtector) Unprotect(b []byte) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(string(b))
}

// newTestMessageCookie builds a string message cookie over a request carrying
// the given cookies (name to Created time) and one cookie of another type.
func newTestMessageCookie(t *testing.T, threshold int, created map[string]int64) (*MessageCookie[string], *httptest.ResponseRecorder) {
	t.Helper()
	options := config_options.NewWicketOptions()
	options.UserInteraction.CookieMessageThreshold = threshold
	request := httptest.NewRequest(http.MethodGet, "https://wicket.test/", nil)
	recorder := httptest.NewRecorder()
	m := NewMessageCookie[string](slog.New(slog.DiscardHandler), options, request, recorder, stubServerUrls{}, encodingProtector{})
	for id, at := range created {
		data, err := m.protect(models_messages.NewMessageWithCreated("payload-"+id, at))
		require.NoError(t, err)
		request.AddCookie(&http.Cookie{Name: m.cookieFullName(id), Value: string(data)})
	}
	request.AddCookie(&http.Cookie{Name: "other.type.x", Value: "v"})
	return m, recorder
}

// expiredCookieNames lists the cookies a response clears.
func expiredCookieNames(recorder *httptest.ResponseRecorder) []string {
	var names []string
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Expires.Equal(time.Unix(0, 0)) || cookie.MaxAge < 0 {
			names = append(names, cookie.Name)
		}
	}
	slices.Sort(names)
	return names
}

func TestMessageCookie_cookieNamesReturnsEveryMatch(t *testing.T) {
	m, _ := newTestMessageCookie(t, 2, map[string]int64{"a": 1, "b": 2, "c": 3})

	names := m.cookieNames()
	slices.Sort(names)
	require.Equal(t, []string{m.cookieFullName("a"), m.cookieFullName("b"), m.cookieFullName("c")}, names)
}

// The overflow purge keeps the newest CookieMessageThreshold messages before
// the write, so up to threshold+1 messages exist after it.
func TestMessageCookie_WritePurgesOverflow(t *testing.T) {
	m, recorder := newTestMessageCookie(t, 2, map[string]int64{"oldest": 100, "middle": 200, "newest": 300})

	require.NoError(t, m.Write("fresh", models_messages.NewMessageWithCreated("payload-fresh", 400)))

	require.Equal(t, []string{m.cookieFullName("oldest")}, expiredCookieNames(recorder))
	var written []string
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == m.cookieFullName("fresh") {
			written = append(written, cookie.Name)
		}
	}
	require.Len(t, written, 1)
}

func TestMessageCookie_WriteBelowThresholdPurgesNothing(t *testing.T) {
	m, recorder := newTestMessageCookie(t, 5, map[string]int64{"a": 100, "b": 200, "c": 300})

	require.NoError(t, m.Write("fresh", models_messages.NewMessageWithCreated("payload-fresh", 400)))

	require.Empty(t, expiredCookieNames(recorder))
}
