// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package infrastructure

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gonewx/wicket"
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

// TestMessageCookie_SecureFollowsTrustedProxy checks the Secure flag of both
// the Set-Cookie written by Write and the one written by clear: it follows
// the scheme forwarded by a trusted proxy (DW-456), and otherwise the TLS
// state of the request.
func TestMessageCookie_SecureFollowsTrustedProxy(t *testing.T) {
	trusted := &config_options.TrustedProxyOptions{
		Networks: []string{"10.0.0.0/8"},
		Headers:  config_options.TrustedProxyHeaderXForwardedProto,
	}
	untrusted := &config_options.TrustedProxyOptions{
		Networks: []string{"192.168.0.0/16"},
		Headers:  config_options.TrustedProxyHeaderXForwardedProto,
	}
	cases := []struct {
		name       string
		proxy      *config_options.TrustedProxyOptions
		nilOptions bool
		tls        bool
		forwarded  string
		want       bool
	}{
		{name: "trusted, forwarded https", proxy: trusted, forwarded: "https", want: true},
		{name: "trusted, tls, forwarded http", proxy: trusted, tls: true, forwarded: "http", want: false},
		{name: "default, forwarded https", proxy: config_options.NewTrustedProxyOptions(), forwarded: "https", want: false},
		{name: "default, tls", proxy: config_options.NewTrustedProxyOptions(), tls: true, want: true},
		{name: "untrusted, forwarded https", proxy: untrusted, forwarded: "https", want: false},
		{name: "untrusted, tls, forwarded http", proxy: untrusted, tls: true, forwarded: "http", want: true},
		{name: "nil options, forwarded https", nilOptions: true, forwarded: "https", want: false},
		{name: "nil options, tls", nilOptions: true, tls: true, want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var options *config_options.WicketOptions
			if !c.nilOptions {
				options = config_options.NewWicketOptions()
				options.TrustedProxy = c.proxy
			}
			request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
			request.RemoteAddr = "10.1.2.3:4567"
			if c.tls {
				request.TLS = &tls.ConnectionState{}
			}
			if c.forwarded != "" {
				request.Header.Set("X-Forwarded-Proto", c.forwarded)
			}

			if !c.nilOptions {
				recorder := httptest.NewRecorder()
				m := NewMessageCookie[string](slog.New(slog.DiscardHandler), options, request, recorder, stubServerUrls{}, encodingProtector{})
				require.NoError(t, m.Write("id", models_messages.NewMessageWithCreated("payload", 1)))
				cookies := recorder.Result().Cookies()
				require.Len(t, cookies, 1)
				require.Equal(t, c.want, cookies[0].Secure, "Write")
			}

			recorder := httptest.NewRecorder()
			m := NewMessageCookie[string](slog.New(slog.DiscardHandler), options, request, recorder, stubServerUrls{}, encodingProtector{})
			m.Clear("id")
			cookies := recorder.Result().Cookies()
			require.Len(t, cookies, 1)
			require.Equal(t, c.want, cookies[0].Secure, "clear")
		})
	}
}

// unmarshalableMessage is a named message type json.Marshal rejects, so
// protect fails; its %T string is a valid cookie name prefix.
type unmarshalableMessage struct{ Fn func() }

// A Write that fails sends no Set-Cookie: the overflow purge runs only after
// the message is protected (DW-459).
func TestMessageCookie_WriteFailureClearsNothing(t *testing.T) {
	t.Run("nil message", func(t *testing.T) {
		m, recorder := newTestMessageCookie(t, 2, map[string]int64{"a": 100, "b": 200, "c": 300})

		err := m.Write("fresh", nil)

		require.ErrorIs(t, err, wicket.ArgumentNullException)
		require.Empty(t, recorder.Header().Values("Set-Cookie"))
	})

	t.Run("protect failure", func(t *testing.T) {
		options := config_options.NewWicketOptions()
		options.UserInteraction.CookieMessageThreshold = 2
		request := httptest.NewRequest(http.MethodGet, "https://wicket.test/", nil)
		recorder := httptest.NewRecorder()
		m := NewMessageCookie[unmarshalableMessage](slog.New(slog.DiscardHandler), options, request, recorder, stubServerUrls{}, encodingProtector{})
		for id, at := range map[string]string{"a": "100", "b": "200", "c": "300"} {
			value := encodingProtector{}.Protect([]byte(`{"Created":` + at + `}`))
			request.AddCookie(&http.Cookie{Name: m.cookieFullName(id), Value: string(value)})
		}
		require.Len(t, m.cookieNames(), 3)

		err := m.Write("fresh", models_messages.NewMessageWithCreated(unmarshalableMessage{}, 400))

		var unsupported *json.UnsupportedTypeError
		require.ErrorAs(t, err, &unsupported)
		require.Empty(t, recorder.Header().Values("Set-Cookie"))
	})
}

// Rewriting an existing id leaves its cookie out of the overflow: it is not
// counted, ranked, read or cleared (DW-509).
func TestMessageCookie_WriteAfterPurgeOfSameName(t *testing.T) {
	cases := []struct {
		name      string
		threshold int
		created   map[string]int64
		// rawFresh values are sent as cookies with the written name, after
		// those of created.
		rawFresh  []string
		purged    []string
		surviving []string
	}{
		{
			name:      "rewrite newest",
			threshold: 2,
			created:   map[string]int64{"fresh": 300, "a": 100},
			purged:    nil,
			surviving: []string{"a", "fresh"},
		},
		{
			name:      "rewrite oldest",
			threshold: 2,
			created:   map[string]int64{"fresh": 100, "middle": 200, "newest": 300},
			purged:    []string{"middle"},
			surviving: []string{"newest", "fresh"},
		},
		{
			name:      "rewrite corrupt",
			threshold: 2,
			created:   map[string]int64{"a": 100, "b": 200},
			rawFresh:  []string{"!"},
			purged:    []string{"a"},
			surviving: []string{"b", "fresh"},
		},
		{
			name:      "rewrite duplicated",
			threshold: 2,
			created:   map[string]int64{"fresh": 300, "a": 100},
			rawFresh:  []string{"!", "!"},
			purged:    nil,
			surviving: []string{"a", "fresh"},
		},
		{
			name:      "rewrite threshold one",
			threshold: 1,
			created:   map[string]int64{"fresh": 100},
			purged:    nil,
			surviving: []string{"fresh"},
		},
		{
			name:      "rewrite threshold one with another",
			threshold: 1,
			created:   map[string]int64{"fresh": 100, "a": 200},
			purged:    []string{"a"},
			surviving: []string{"fresh"},
		},
		{
			name:      "name extending the written name",
			threshold: 2,
			created:   map[string]int64{"fresh": 300, "fresh2": 100, "a": 200},
			purged:    []string{"fresh2"},
			surviving: []string{"a", "fresh"},
		},
		{
			name:      "rewrite threshold zero",
			threshold: 0,
			created:   map[string]int64{"fresh": 100},
			purged:    nil,
			surviving: []string{"fresh"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, recorder := newTestMessageCookie(t, c.threshold, c.created)
			for _, value := range c.rawFresh {
				m.request.AddCookie(&http.Cookie{Name: m.cookieFullName("fresh"), Value: value})
			}
			requestNames := m.cookieNames()

			message := models_messages.NewMessageWithCreated("payload-fresh", 400)
			require.NoError(t, m.Write("fresh", message))

			require.Equal(t, fullNames(m, c.purged...), expiredCookieNames(recorder))
			require.Equal(t, fullNames(m, c.surviving...), survivingCookieNames(requestNames, recorder))
			want, err := m.protect(message)
			require.NoError(t, err)
			var written []string
			for _, cookie := range recorder.Result().Cookies() {
				if cookie.Name == m.cookieFullName("fresh") {
					written = append(written, cookie.Value)
				}
			}
			require.Equal(t, []string{string(want)}, written)
		})
	}
}

// A name the request repeats counts once, and the overflow purge clears it once
// (DW-539). The values here are readable; for unreadable ones see
// TestMessageCookie_WriteReadsEachNameOnce.
func TestMessageCookie_WritePurgeCountsRepeatedNameOnce(t *testing.T) {
	cases := []struct {
		name      string
		threshold int
		created   map[string]int64
		// repeated ids are sent once more, after the cookies of created.
		repeated  []string
		purged    []string
		surviving []string
	}{
		{
			name:      "repeated other",
			threshold: 2,
			created:   map[string]int64{"a": 100},
			repeated:  []string{"a"},
			purged:    nil,
			surviving: []string{"a", "fresh"},
		},
		{
			name:      "repeated newest with distinct",
			threshold: 2,
			created:   map[string]int64{"a": 200, "b": 100},
			repeated:  []string{"a"},
			purged:    []string{"b"},
			surviving: []string{"a", "fresh"},
		},
		{
			name:      "repeated oldest",
			threshold: 2,
			created:   map[string]int64{"a": 100, "b": 200},
			repeated:  []string{"a"},
			purged:    []string{"a"},
			surviving: []string{"b", "fresh"},
		},
		{
			name:      "distinct overflow",
			threshold: 3,
			created:   map[string]int64{"a": 100, "b": 200, "c": 300},
			repeated:  []string{"c"},
			purged:    []string{"a"},
			surviving: []string{"b", "c", "fresh"},
		},
		{
			name:      "repeated threshold one",
			threshold: 1,
			created:   map[string]int64{"a": 100},
			repeated:  []string{"a"},
			purged:    []string{"a"},
			surviving: []string{"fresh"},
		},
		{
			name:      "repeated other and written",
			threshold: 2,
			created:   map[string]int64{"a": 100, "fresh": 50},
			repeated:  []string{"a", "fresh", "a"},
			purged:    nil,
			surviving: []string{"a", "fresh"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, recorder := newTestMessageCookie(t, c.threshold, c.created)
			for _, id := range c.repeated {
				cookie, err := m.request.Cookie(m.cookieFullName(id))
				require.NoError(t, err)
				m.request.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
			}
			requestNames := m.cookieNames()
			require.Len(t, requestNames, len(c.created)+len(c.repeated))

			require.NoError(t, m.Write("fresh", models_messages.NewMessageWithCreated("payload-fresh", 400)))

			require.Equal(t, fullNames(m, c.purged...), expiredCookieNames(recorder))
			require.Equal(t, fullNames(m, c.surviving...), survivingCookieNames(requestNames, recorder))
		})
	}
}

// unreadableCounter is a slog.Handler counting the Info records about a cookie
// that cannot be decrypted, and the records above Info.
type unreadableCounter struct{ count, loud int }

func (*unreadableCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h *unreadableCounter) Handle(_ context.Context, record slog.Record) error {
	switch {
	case record.Level > slog.LevelInfo:
		h.loud++
	case record.Level == slog.LevelInfo && record.Message == "Error unprotecting message cookie":
		h.count++
	}
	return nil
}
func (h *unreadableCounter) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *unreadableCounter) WithGroup(string) slog.Handler      { return h }

// readCounter is an encodingProtector counting its Unprotect calls.
type readCounter struct {
	encodingProtector
	count int
}

func (p *readCounter) Unprotect(b []byte) ([]byte, error) {
	p.count++
	return p.encodingProtector.Unprotect(b)
}

// Writing a message reads each other name at most once: an unreadable cookie is
// logged and cleared once, whether or not the overflow purge covers it, and
// valid cookies are still ranked by their Created time (DW-546).
func TestMessageCookie_WriteReadsEachNameOnce(t *testing.T) {
	// corrupt cookies have an unprotectable value; the others are valid.
	type sent struct {
		id      string
		created int64
		corrupt bool
	}
	type testCase struct {
		name      string
		threshold int
		// cookies are sent in this order.
		cookies   []sent
		cleared   []string
		surviving []string
		errors    int
		reads     int
	}
	corruptCookies := func(n int) (cookies []sent, ids []string) {
		for i := range n {
			id := "c" + strconv.Itoa(i)
			cookies = append(cookies, sent{id: id, corrupt: true})
			ids = append(ids, id)
		}
		return cookies, ids
	}

	cases := []testCase{
		{
			name:      "corrupt and valid",
			threshold: 2,
			cookies:   []sent{{id: "a", created: 100}, {id: "x", corrupt: true}, {id: "b", created: 200}, {id: "y", corrupt: true}},
			cleared:   []string{"a", "x", "y"},
			surviving: []string{"b", "fresh"},
			errors:    2,
			reads:     4,
		},
		{
			name:      "corrupt within the kept ones",
			threshold: 3,
			cookies:   []sent{{id: "a", created: 100}, {id: "x", corrupt: true}, {id: "y", corrupt: true}},
			cleared:   []string{"x", "y"},
			surviving: []string{"a", "fresh"},
			errors:    2,
			reads:     3,
		},
		{
			name:      "corrupt repeated",
			threshold: 2,
			cookies:   []sent{{id: "x", corrupt: true}, {id: "a", created: 100}, {id: "x", corrupt: true}},
			cleared:   []string{"x"},
			surviving: []string{"a", "fresh"},
			errors:    1,
			reads:     2,
		},
		{
			name:      "valid out of order",
			threshold: 4,
			cookies: []sent{
				{id: "c", created: 300}, {id: "a", created: 100}, {id: "f", created: 600},
				{id: "b", created: 200}, {id: "e", created: 500}, {id: "d", created: 400},
			},
			cleared:   []string{"a", "b", "c"},
			surviving: []string{"d", "e", "f", "fresh"},
			reads:     6,
		},
		{
			name:      "lone corrupt, threshold one",
			threshold: 1,
			cookies:   []sent{{id: "x", corrupt: true}},
			cleared:   []string{"x"},
			surviving: []string{"fresh"},
			errors:    1,
			reads:     1,
		},
		{
			name:      "lone corrupt, threshold zero",
			threshold: 0,
			cookies:   []sent{{id: "x", corrupt: true}},
			cleared:   []string{"x"},
			surviving: []string{"fresh"},
			errors:    1,
			reads:     1,
		},
		{
			name:      "valid created at zero",
			threshold: 2,
			cookies:   []sent{{id: "z", created: 0}, {id: "a", created: 100}},
			cleared:   []string{"z"},
			surviving: []string{"a", "fresh"},
			reads:     2,
		},
		{
			// the corrupt cookie ties with the valid ones, whichever is first.
			name:      "corrupt between valid created at zero",
			threshold: 1,
			cookies:   []sent{{id: "y", created: 0}, {id: "x", corrupt: true}, {id: "z", created: 0}},
			cleared:   []string{"x", "y", "z"},
			surviving: []string{"fresh"},
			errors:    1,
			reads:     3,
		},
		{
			name:      "corrupt written name",
			threshold: 2,
			cookies:   []sent{{id: "fresh", corrupt: true}, {id: "a", created: 100}, {id: "b", created: 200}},
			cleared:   []string{"a"},
			surviving: []string{"b", "fresh"},
			reads:     2,
		},
	}
	for _, n := range []int{2, 5, 20, 100} {
		cookies, ids := corruptCookies(n)
		cases = append(cases, testCase{
			name:      "corrupt " + strconv.Itoa(n),
			threshold: n,
			cookies:   cookies,
			cleared:   ids,
			surviving: []string{"fresh"},
			errors:    n,
			reads:     n,
		})
	}
	below, belowIDs := corruptCookies(4)
	cases = append(cases, testCase{
		name:      "corrupt below threshold",
		threshold: 5,
		cookies:   below,
		surviving: append(belowIDs, "fresh"),
	})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, recorder := newTestMessageCookie(t, c.threshold, nil)
			logged := &unreadableCounter{}
			m.logger = slog.New(logged)
			protector := &readCounter{}
			m.protector = protector
			for _, cookie := range c.cookies {
				value := "!"
				if !cookie.corrupt {
					data, err := m.protect(models_messages.NewMessageWithCreated("payload-"+cookie.id, cookie.created))
					require.NoError(t, err)
					value = string(data)
				}
				m.request.AddCookie(&http.Cookie{Name: m.cookieFullName(cookie.id), Value: value})
			}
			requestNames := m.cookieNames()
			require.Len(t, requestNames, len(c.cookies))

			require.NoError(t, m.Write("fresh", models_messages.NewMessageWithCreated("payload-fresh", 1000)))

			require.Equal(t, fullNames(m, c.cleared...), expiredCookieNames(recorder))
			require.Equal(t, fullNames(m, c.surviving...), survivingCookieNames(requestNames, recorder))
			require.Equal(t, c.errors, logged.count)
			require.Zero(t, logged.loud)
			require.Equal(t, c.reads, protector.count)
		})
	}
}
