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

// survivingCookieNames lists the message cookies left after a response: the
// request's cookies of the type, minus those the response clears, plus those
// it sets; the last Set-Cookie of a name decides.
func survivingCookieNames(requestNames []string, recorder *httptest.ResponseRecorder) []string {
	alive := map[string]bool{}
	for _, name := range requestNames {
		alive[name] = true
	}
	for _, cookie := range recorder.Result().Cookies() {
		alive[cookie.Name] = !(cookie.Expires.Equal(time.Unix(0, 0)) || cookie.MaxAge < 0)
	}
	var names []string
	for name, ok := range alive {
		if ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func fullNames(m *MessageCookie[string], ids ...string) []string {
	var names []string
	for _, id := range ids {
		names = append(names, m.cookieFullName(id))
	}
	slices.Sort(names)
	return names
}

// Writing a message keeps the newest CookieMessageThreshold-1 messages before
// the write, so at most max(CookieMessageThreshold, 1) messages of the type
// exist after it (DW-448).
func TestMessageCookie_WritePurgesOverflow(t *testing.T) {
	cases := []struct {
		name      string
		threshold int
		created   map[string]int64
		purged    []string
		surviving []string
	}{
		{
			name:      "above threshold",
			threshold: 2,
			created:   map[string]int64{"oldest": 100, "middle": 200, "newest": 300},
			purged:    []string{"oldest", "middle"},
			surviving: []string{"newest", "fresh"},
		},
		{
			name:      "at threshold",
			threshold: 2,
			created:   map[string]int64{"a": 100, "b": 200},
			purged:    []string{"a"},
			surviving: []string{"b", "fresh"},
		},
		{
			name:      "threshold one",
			threshold: 1,
			created:   map[string]int64{"a": 100},
			purged:    []string{"a"},
			surviving: []string{"fresh"},
		},
		{
			name:      "threshold minus one existing",
			threshold: 2,
			created:   map[string]int64{"a": 100},
			purged:    nil,
			surviving: []string{"a", "fresh"},
		},
		{
			name:      "negative threshold",
			threshold: -1,
			created:   map[string]int64{"a": 100},
			purged:    []string{"a"},
			surviving: []string{"fresh"},
		},
		{
			name:      "threshold zero",
			threshold: 0,
			created:   map[string]int64{"a": 100, "b": 200},
			purged:    []string{"a", "b"},
			surviving: []string{"fresh"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, recorder := newTestMessageCookie(t, c.threshold, c.created)
			requestNames := m.cookieNames()

			require.NoError(t, m.Write("fresh", models_messages.NewMessageWithCreated("payload-fresh", 400)))

			purged := expiredCookieNames(recorder)
			require.Equal(t, fullNames(m, c.purged...), purged)
			require.NotContains(t, purged, "other.type.x")
			surviving := survivingCookieNames(requestNames, recorder)
			require.Equal(t, fullNames(m, c.surviving...), surviving)
			require.LessOrEqual(t, len(surviving), max(c.threshold, 1))
		})
	}
}

func TestMessageCookie_WriteBelowThresholdPurgesNothing(t *testing.T) {
	m, recorder := newTestMessageCookie(t, 5, map[string]int64{"a": 100, "b": 200, "c": 300})

	require.NoError(t, m.Write("fresh", models_messages.NewMessageWithCreated("payload-fresh", 400)))

	require.Empty(t, expiredCookieNames(recorder))
}
