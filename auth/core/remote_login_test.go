// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	cookiespkg "github.com/gonewx/wicket/cookies"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

var loginTestStart = time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)

// loginTestHandler is a handler for one request at the time now.
func loginTestHandler(now time.Time, target string, configure func(*RemoteOptions)) (*RemoteHandler[*RemoteOptions], *httptest.ResponseRecorder) {
	clock := common.NewMockSystemClock()
	clock.SetNow(now)
	recorder := httptest.NewRecorder()
	h := newCorrelationTestHandler(clock, httptest.NewRequest(http.MethodGet, "http://example.com"+target, nil), recorder)
	h.Scheme = auth.NewScheme("ext", "handler")
	h.Options.SetCallbackPath("/signin-ext")
	if configure != nil {
		configure(h.Options)
	}
	return h, recorder
}

// startLoginAt starts a login and returns its properties and its cookie.
func startLoginAt(t *testing.T, now time.Time, configure func(*RemoteOptions)) (*auth.Properties, *http.Cookie) {
	t.Helper()
	h, recorder := loginTestHandler(now, "/challenge", configure)
	properties := auth.NewProperties()
	require.NoError(t, h.GenerateCorrelationId(properties))
	cookies := recorder.Result().Cookies()
	require.Len(t, cookies, 1)
	return properties, cookies[0]
}

func TestCorrelationCookieAttributes(t *testing.T) {
	t.Parallel()

	duration := func(d time.Duration) *time.Duration { return &d }
	tests := map[string]struct {
		configure  func(*RemoteOptions)
		pathBase   string
		feature    bool
		wantPath   string
		wantMaxAge int
	}{
		"no feature":        {wantPath: "/signin-ext", wantMaxAge: 900},
		"path base":         {feature: true, pathBase: "/app", wantPath: "/app/signin-ext", wantMaxAge: 900},
		"feature, no base":  {feature: true, wantPath: "/signin-ext", wantMaxAge: 900},
		"encoded path":      {configure: func(o *RemoteOptions) { o.SetCallbackPath("/a b") }, wantPath: "/a%20b", wantMaxAge: 900},
		"explicit path":     {configure: func(o *RemoteOptions) { o.CorrelationCookie().SetPath("/x") }, wantPath: "/x", wantMaxAge: 900},
		"host prefix":       {configure: func(o *RemoteOptions) { o.CorrelationCookie().SetName("__Host-login.") }, wantPath: "/", wantMaxAge: 900},
		"host prefix, base": {configure: func(o *RemoteOptions) { o.CorrelationCookie().SetName("__Host-login.") }, feature: true, pathBase: "/app", wantPath: "/", wantMaxAge: 900},
		"host prefix, path": {configure: func(o *RemoteOptions) {
			o.CorrelationCookie().SetName("__Host-login.")
			o.CorrelationCookie().SetPath("/x")
		}, wantPath: "/x", wantMaxAge: 900},
		"scripts allowed":    {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.HttpOnly = false }, wantPath: "/signin-ext", wantMaxAge: 900},
		"other limit":        {configure: func(o *RemoteOptions) { o.SetRemoteAuthenticationTimeout(time.Hour) }, wantPath: "/signin-ext", wantMaxAge: 3600},
		"shorter MaxAge":     {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.MaxAge = duration(time.Minute) }, wantPath: "/signin-ext", wantMaxAge: 60},
		"longer MaxAge":      {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.MaxAge = duration(time.Hour) }, wantPath: "/signin-ext", wantMaxAge: 900},
		"shorter Expiration": {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.Expiration = duration(time.Minute) }, wantPath: "/signin-ext", wantMaxAge: 60},
		"longer Expiration":  {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.Expiration = duration(time.Hour) }, wantPath: "/signin-ext", wantMaxAge: 900},
		"both": {configure: func(o *RemoteOptions) {
			o.correlationCookieBuilder.MaxAge = duration(2 * time.Minute)
			o.correlationCookieBuilder.Expiration = duration(time.Minute)
		}, wantPath: "/signin-ext", wantMaxAge: 120},
		"MaxAge zero":         {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.MaxAge = duration(0) }, wantPath: "/signin-ext", wantMaxAge: 900},
		"MaxAge negative":     {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.MaxAge = duration(-time.Minute) }, wantPath: "/signin-ext", wantMaxAge: 900},
		"Expiration zero":     {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.Expiration = duration(0) }, wantPath: "/signin-ext", wantMaxAge: 900},
		"Expiration negative": {configure: func(o *RemoteOptions) { o.correlationCookieBuilder.Expiration = duration(-time.Minute) }, wantPath: "/signin-ext", wantMaxAge: 900},
		"MaxAge zero, Expiration set": {configure: func(o *RemoteOptions) {
			o.correlationCookieBuilder.MaxAge = duration(0)
			o.correlationCookieBuilder.Expiration = duration(time.Minute)
		}, wantPath: "/signin-ext", wantMaxAge: 60},
		"host prefix, small letters": {configure: func(o *RemoteOptions) { o.CorrelationCookie().SetName("__host-login.") }, feature: true, pathBase: "/app", wantPath: "/", wantMaxAge: 900},
		"host prefix, capitals":      {configure: func(o *RemoteOptions) { o.CorrelationCookie().SetName("__HOST-login.") }, wantPath: "/", wantMaxAge: 900},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			withFeature := func(h *RemoteHandler[*RemoteOptions]) {
				if tc.feature {
					feature := NewFeature()
					feature.SetOriginalPathBase(tc.pathBase)
					h.request = h.request.WithContext(ContextWithFeature(h.request.Context(), feature))
				}
			}
			h, recorder := loginTestHandler(loginTestStart, "/challenge", tc.configure)
			withFeature(h)
			properties := auth.NewProperties()
			require.NoError(t, h.GenerateCorrelationId(properties))

			cookie := recorder.Result().Cookies()[0]
			require.Equal(t, h.Options.CorrelationCookie().Name()+properties.Items[CorrelationProperty], cookie.Name)
			require.Len(t, properties.Items[CorrelationProperty], 56)
			require.True(t, strings.HasPrefix(properties.Items[CorrelationProperty], fmt.Sprint(loginTestStart.UnixMilli())))
			require.Equal(t, tc.wantPath, cookie.Path)
			require.Equal(t, tc.wantMaxAge, cookie.MaxAge)
			require.True(t, cookie.HttpOnly)
			require.Equal(t, http.SameSiteNoneMode, cookie.SameSite)

			// The deletion has to name the same path.
			back, answered := loginTestHandler(loginTestStart, "/signin-ext", tc.configure)
			withFeature(back)
			back.Request().AddCookie(cookie)
			valid, err := back.ValidateCorrelationId(properties)
			require.NoError(t, err)
			require.True(t, valid)
			deleted := answered.Result().Cookies()
			require.Len(t, deleted, 1)
			require.Equal(t, tc.wantPath, deleted[0].Path)
			require.True(t, deleted[0].HttpOnly)
		})
	}
}

func TestRemoteLoginTimeLimitMustBePositive(t *testing.T) {
	t.Parallel()

	for _, limit := range []time.Duration{0, -time.Second} {
		h, recorder := loginTestHandler(loginTestStart, "/challenge", func(o *RemoteOptions) { o.SetRemoteAuthenticationTimeout(limit) })
		properties := auth.NewProperties()
		require.ErrorIs(t, h.GenerateCorrelationId(properties), ErrInvalidRemoteAuthenticationTimeout)
		require.Empty(t, recorder.Header().Values("Set-Cookie"))
		require.Empty(t, properties.Items)
	}
	for limit, want := range map[time.Duration]int{500 * time.Millisecond: 1, time.Second: 1, 1500 * time.Millisecond: 2} {
		_, cookie := startLoginAt(t, loginTestStart, func(o *RemoteOptions) { o.SetRemoteAuthenticationTimeout(limit) })
		require.Equal(t, want, cookie.MaxAge, "%v", limit)
	}
}

// TestRemoteLoginTimeLimitHasAnUpperBound checks that a limit meant as "none"
// lets a user log in.
func TestRemoteLoginTimeLimitHasAnUpperBound(t *testing.T) {
	t.Parallel()

	const longest = 400 * 24 * time.Hour
	for _, limit := range []time.Duration{longest - time.Second, longest, longest + 1, math.MaxInt64 - time.Second, math.MaxInt64} {
		t.Run(limit.String(), func(t *testing.T) {
			t.Parallel()

			configure := func(o *RemoteOptions) {
				o.SetRemoteAuthenticationTimeout(limit)
				o.correlationCookieBuilder.MaxAge = &limit
			}
			want := min(limit, longest)
			for after, expired := range map[time.Duration]bool{0: false, want: false, want + time.Second: true} {
				properties, cookie := startLoginAt(t, loginTestStart, configure)
				require.Equal(t, int(want/time.Second), cookie.MaxAge)
				require.Equal(t, fmt.Sprint(loginTestStart.Add(want).Unix()), properties.Items[RemoteLoginDeadlineProperty])
				h, _ := loginTestHandler(loginTestStart.Add(after), "/signin-ext", configure)
				h.Request().AddCookie(cookie)
				valid, err := h.ValidateCorrelationId(properties)
				if expired {
					require.ErrorIs(t, err, ErrRemoteLoginExpired)
					continue
				}
				require.NoError(t, err)
				require.True(t, valid)
			}
		})
	}
}

// TestCorrelationRemovalKeepsAttributes checks that a deletion has the
// attributes of the cookie: browsers ignore one that lacks the Domain, or for
// some names one that lacks Secure.
func TestCorrelationRemovalKeepsAttributes(t *testing.T) {
	t.Parallel()

	configure := func(o *RemoteOptions) {
		o.CorrelationCookie().SetSecurePolicy(cookiespkg.CookieSecurePolicyAlways)
		o.correlationCookieBuilder.Domain = "example.com"
	}
	properties, cookie := startLoginAt(t, loginTestStart, configure)
	require.True(t, cookie.Secure)
	require.Equal(t, "example.com", cookie.Domain)
	// The current login is over and there are too many others.
	h, recorder := loginTestHandler(loginTestStart.Add(time.Hour), "/signin-ext", configure)
	h.Request().AddCookie(cookie)
	for n := range 21 {
		h.Request().AddCookie(&http.Cookie{Name: CorrelationPrefix + fakeId(int64(n+1000), n), Value: CorrelationMarker})
	}
	_, err := h.ValidateCorrelationId(properties)
	require.ErrorIs(t, err, ErrRemoteLoginExpired)
	deleted := recorder.Result().Cookies()
	require.Len(t, deleted, 2)
	for _, deletion := range deleted {
		require.Equal(t, -1, deletion.MaxAge)
		require.True(t, deletion.Secure)
		require.True(t, deletion.HttpOnly)
		require.Equal(t, "example.com", deletion.Domain)
		require.Equal(t, http.SameSiteNoneMode, deletion.SameSite)
	}
}

func TestRemoteLoginWithoutDeadlineIsRefused(t *testing.T) {
	t.Parallel()

	for name, deadline := range map[string]*string{
		"missing": nil, "empty": new(""), "text": new("soon"), "fraction": new("99999999999.5"),
		"too large": new("99999999999999999999"), "date": new("Fri, 25 Dec 2099 08:00:00 UTC"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			properties, cookie := startLoginAt(t, loginTestStart, nil)
			properties.SetString(RemoteLoginDeadlineProperty, deadline)
			h, recorder := loginTestHandler(loginTestStart, "/signin-ext", nil)
			h.Request().AddCookie(cookie)
			valid, err := h.ValidateCorrelationId(properties)
			require.ErrorIs(t, err, ErrRemoteLoginExpired)
			require.False(t, valid)
			require.NotContains(t, properties.Items, RemoteLoginDeadlineProperty)
			deleted := recorder.Result().Cookies()
			require.Len(t, deleted, 1)
			require.Equal(t, cookie.Name, deleted[0].Name)
			require.Equal(t, -1, deleted[0].MaxAge)
		})
	}
}

// fakeId is a correlation id: of an earlier version when start is zero.
func fakeId(start int64, n int) string {
	random := make([]byte, 32)
	random[0], random[1] = byte(n), byte(n>>8)
	id := base64.RawURLEncoding.EncodeToString(random)
	if start == 0 {
		return id
	}
	return fmt.Sprintf("%013d", start) + id
}

// removedBy returns the names of the cookies a response removes, each once, in
// the order of the response.
func removedBy(recorder *httptest.ResponseRecorder) []string {
	var names []string
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.MaxAge < 0 && !slices.Contains(names, cookie.Name) {
			names = append(names, cookie.Name)
		}
	}
	return names
}

func TestCorrelationRemovalKeepsOtherCookies(t *testing.T) {
	t.Parallel()

	id := fakeId(0, 1)
	others := []*http.Cookie{
		{Name: CorrelationPrefix, Value: CorrelationMarker},
		{Name: CorrelationPrefix + "session", Value: CorrelationMarker},
		{Name: CorrelationPrefix + id + "x", Value: CorrelationMarker},
		{Name: CorrelationPrefix + "176665200000x" + id, Value: CorrelationMarker},
		{Name: CorrelationPrefix + "+766652000000" + id, Value: CorrelationMarker},
		{Name: CorrelationPrefix + fakeId(1, 2), Value: "something else"},
		{Name: CorrelationPrefix + fakeId(0, 3), Value: ""},
		{Name: CorrelationPrefix + id[:42], Value: CorrelationMarker},
		{Name: "other", Value: CorrelationMarker},
	}
	h, recorder := loginTestHandler(loginTestStart, "/challenge", nil)
	for _, cookie := range others {
		h.Request().AddCookie(cookie)
	}
	for n := range 25 {
		h.Request().AddCookie(&http.Cookie{Name: CorrelationPrefix + fakeId(int64(n+1000), n), Value: CorrelationMarker})
	}
	require.NoError(t, h.GenerateCorrelationId(auth.NewProperties()))

	// 25 and the new one, six too many: the other cookies do not count.
	removed := removedBy(recorder)
	require.Len(t, removed, 6)
	for n, name := range removed {
		require.Equal(t, CorrelationPrefix+fakeId(int64(n+1000), n), name)
	}
}

func TestCorrelationRemovalIgnoresCookieOrder(t *testing.T) {
	t.Parallel()

	for range 20 {
		var cookies []*http.Cookie
		for n := range 24 {
			cookies = append(cookies, &http.Cookie{Name: CorrelationPrefix + fakeId(loginTestStart.UnixMilli()-int64(1000-n), 100-n), Value: CorrelationMarker})
		}
		cookies = append(cookies, &http.Cookie{Name: CorrelationPrefix + fakeId(0, 1), Value: CorrelationMarker})
		want := []string{cookies[24].Name, cookies[0].Name, cookies[1].Name, cookies[2].Name, cookies[3].Name}
		rand.Shuffle(len(cookies), func(i, j int) { cookies[i], cookies[j] = cookies[j], cookies[i] })

		properties, current := startLoginAt(t, loginTestStart.Add(-time.Minute), nil)
		h, recorder := loginTestHandler(loginTestStart, "/signin-ext", nil)
		for _, cookie := range append(cookies, current) {
			h.Request().AddCookie(cookie)
		}
		valid, err := h.ValidateCorrelationId(properties)
		require.NoError(t, err)
		require.True(t, valid)
		// The 25 others are five too many; the login that comes back is not
		// counted.
		require.Equal(t, want, removedBy(recorder))

		// A cookie of an earlier version is removed for both paths it may have.
		var paths []string
		for _, cookie := range recorder.Result().Cookies() {
			if cookie.Name == want[0] {
				paths = append(paths, cookie.Path)
			}
		}
		require.Equal(t, []string{"/signin-ext", "/"}, paths)
	}
}

// ownHandler is a remote handler a host builds directly on RemoteHandler. Its
// state is the entries of the properties that keep returns.
type ownHandler struct {
	*RemoteHandler[*RemoteOptions]
	state map[string]string
	keep  func(*auth.Properties) map[string]string
}

func (h *ownHandler) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	properties := auth.NewProperties()
	for key, value := range h.state {
		properties.Items[key] = value
	}
	valid, err := h.ValidateCorrelationId(properties)
	if err != nil {
		return nil, err
	}
	if !valid {
		return auth.HandleRequestFail(errors.New("correlation failed"), properties), nil
	}
	return auth.HandleRequestSuccess(auth.NewTicket(nil, h.Scheme.Name, properties)), nil
}

func (h *ownHandler) start(t *testing.T) *http.Cookie {
	t.Helper()
	properties := auth.NewProperties()
	require.NoError(t, h.GenerateCorrelationId(properties))
	h.state = h.keep(properties)
	cookies := h.Response().(*httptest.ResponseRecorder).Result().Cookies()
	return cookies[len(cookies)-1]
}

func newOwnHandler(now time.Time, target string, keep func(*auth.Properties) map[string]string) (*ownHandler, *httptest.ResponseRecorder) {
	base, recorder := loginTestHandler(now, target, nil)
	return &ownHandler{RemoteHandler: base, keep: keep}, recorder
}

// TestOwnRemoteHandlerIsLimited checks that a handler built directly on
// RemoteHandler is limited without doing anything for it.
func TestOwnRemoteHandlerIsLimited(t *testing.T) {
	t.Parallel()

	all := func(p *auth.Properties) map[string]string { return p.Items }
	come := func(t *testing.T, starter *ownHandler, cookie *http.Cookie, now time.Time) (*auth.HandleRequestResult, error, *httptest.ResponseRecorder) {
		t.Helper()
		back, recorder := newOwnHandler(now, "/signin-ext", nil)
		back.state = starter.state
		if cookie != nil {
			back.Request().AddCookie(cookie)
		}
		result, err := back.HandleRemoteAuthenticate()
		return result, err, recorder
	}

	t.Run("cookie and time limit", func(t *testing.T) {
		t.Parallel()
		for late, want := range map[time.Duration]error{15 * time.Minute: nil, 15*time.Minute + time.Second: ErrRemoteLoginExpired} {
			starter, _ := newOwnHandler(loginTestStart, "/challenge", all)
			cookie := starter.start(t)
			require.Equal(t, "/signin-ext", cookie.Path)
			require.Equal(t, 900, cookie.MaxAge)
			result, err, _ := come(t, starter, cookie, loginTestStart.Add(late))
			require.ErrorIs(t, err, want)
			if want == nil {
				require.True(t, result.Succeeded())
			}
		}
	})

	t.Run("removal", func(t *testing.T) {
		t.Parallel()
		starter, recorder := newOwnHandler(loginTestStart, "/challenge", all)
		for n := range 25 {
			starter.Request().AddCookie(&http.Cookie{Name: CorrelationPrefix + fakeId(0, n), Value: CorrelationMarker})
		}
		starter.start(t)
		require.Len(t, removedBy(recorder), 6)
	})

	t.Run("encrypted state, cookie gone", func(t *testing.T) {
		t.Parallel()
		format := NewLoginStateFormat("ext", passingProtector{})
		starter, _ := newOwnHandler(loginTestStart, "/challenge", all)
		properties := auth.NewProperties()
		require.NoError(t, starter.GenerateCorrelationId(properties))
		state, err := format.Protect(properties)
		require.NoError(t, err)
		back, _ := newOwnHandler(loginTestStart.Add(time.Hour), "/signin-ext", nil)
		read := back.ReadState(format, state)
		require.NotNil(t, read)
		require.Equal(t, map[string]string{CorrelationProperty: properties.Items[CorrelationProperty]}, read.Items)
		back.state = read.Items
		_, err = back.HandleRemoteAuthenticate()
		require.ErrorIs(t, err, ErrRemoteLoginExpired)
		require.Nil(t, back.ReadState(format, "x"+state))
	})

	t.Run("state with the correlation id only", func(t *testing.T) {
		t.Parallel()
		starter, _ := newOwnHandler(loginTestStart, "/challenge", func(p *auth.Properties) map[string]string {
			return map[string]string{CorrelationProperty: p.Items[CorrelationProperty]}
		})
		cookie := starter.start(t)
		_, err, _ := come(t, starter, cookie, loginTestStart)
		require.ErrorIs(t, err, ErrRemoteLoginExpired)
	})
}

// TestReadState checks what a handler of a host gets from LoginStateFormat
// when it reads the state of a login.
func TestReadState(t *testing.T) {
	t.Parallel()

	format := NewLoginStateFormat("ext", passingProtector{})
	start := func(t *testing.T) (string, string, *http.Cookie) {
		t.Helper()
		h, recorder := loginTestHandler(loginTestStart, "/challenge", nil)
		properties := auth.NewProperties()
		target := "/after"
		properties.SetRedirectUri(&target)
		require.NoError(t, h.GenerateCorrelationId(properties))
		state, err := format.Protect(properties)
		require.NoError(t, err)
		return state, properties.Items[CorrelationProperty], recorder.Result().Cookies()[0]
	}
	late := loginTestStart.Add(15*time.Minute + time.Second)

	t.Run("round trip", func(t *testing.T) {
		t.Parallel()
		state, _, cookie := start(t)
		h, _ := loginTestHandler(loginTestStart, "/signin-ext", nil)
		h.Request().AddCookie(cookie)
		properties := h.ReadState(format, state)
		require.NotNil(t, properties)
		require.Equal(t, "/after", *properties.RedirectUri())
		valid, err := h.ValidateCorrelationId(properties)
		require.NoError(t, err)
		require.True(t, valid)
	})

	t.Run("cookie gone, login may be under way", func(t *testing.T) {
		t.Parallel()
		state, _, _ := start(t)
		h, _ := loginTestHandler(loginTestStart.Add(15*time.Minute), "/signin-ext", nil)
		require.Nil(t, h.ReadState(format, state))
	})

	t.Run("cookie gone, login over", func(t *testing.T) {
		t.Parallel()
		state, id, _ := start(t)
		for _, sent := range []string{state, id, id + ".anything"} {
			h, recorder := loginTestHandler(late, "/signin-ext", nil)
			properties := h.ReadState(format, sent)
			require.NotNil(t, properties)
			require.Equal(t, map[string]string{CorrelationProperty: id}, properties.Items)
			require.Empty(t, properties.Parameters())
			valid, err := h.ValidateCorrelationId(properties)
			require.ErrorIs(t, err, ErrRemoteLoginExpired)
			require.False(t, valid)
			require.Empty(t, recorder.Header().Values("Set-Cookie"))
		}
	})

	t.Run("cookie gone, longest limit", func(t *testing.T) {
		t.Parallel()
		state, id, _ := start(t)
		unlimited := func(o *RemoteOptions) { o.SetRemoteAuthenticationTimeout(math.MaxInt64) }
		h, _ := loginTestHandler(loginTestStart.Add(24*time.Hour), "/signin-ext", unlimited)
		require.Nil(t, h.ReadState(format, state))
		h, _ = loginTestHandler(loginTestStart.Add(401*24*time.Hour), "/signin-ext", unlimited)
		properties := h.ReadState(format, state)
		require.NotNil(t, properties)
		require.Equal(t, map[string]string{CorrelationProperty: id}, properties.Items)
	})

	t.Run("id of another form", func(t *testing.T) {
		t.Parallel()
		state, id, cookie := start(t)
		_, sealed, _ := strings.Cut(state, ".")
		for _, other := range []string{
			"", "session", id[1:], id + "x", id[loginStartDigits:], "x" + id[1:], "+" + id[1:], id[:55] + "=", id[:55] + " ", id[:20] + ";" + id[21:],
			strings.Repeat("0", loginStartDigits), strings.Repeat("0", loginStartDigits) + "session",
		} {
			h, _ := loginTestHandler(late, "/signin-ext", nil)
			// The browser has a cookie of that name, with a valid key.
			h.Request().Header.Set("Cookie", CorrelationPrefix+other+"="+cookie.Value)
			require.Nil(t, h.ReadState(format, other+"."+sealed), "%q", other)
			require.Nil(t, h.ReadState(format, other), "%q", other)
		}
	})

	t.Run("format of the host", func(t *testing.T) {
		t.Parallel()
		own := NewPropertiesDataFormat(passingProtector{})
		properties := auth.NewProperties()
		properties.Items["item"] = "value"
		state, err := own.Protect(properties)
		require.NoError(t, err)
		h, _ := loginTestHandler(late, "/signin-ext", nil)
		require.Equal(t, "value", h.ReadState(own, state).Items["item"])
	})
}

// TestLoginStateFormatNeedsALogin checks the format without a request.
func TestLoginStateFormatNeedsALogin(t *testing.T) {
	t.Parallel()

	format := NewLoginStateFormat("ext", passingProtector{})
	plain := auth.NewProperties()
	named := auth.NewProperties()
	named.Items[CorrelationProperty] = fakeId(1000, 1)
	for name, properties := range map[string]*auth.Properties{"nil": nil, "empty": plain, "id without a key": named} {
		_, err := format.Protect(properties)
		require.Error(t, err, name)
	}
	started, _ := startLoginAt(t, loginTestStart, nil)
	state, err := format.Protect(started)
	require.NoError(t, err)
	require.Nil(t, format.Unprotect(state))
	require.Nil(t, format.UnprotectWithPurpose(state, ""))
	again, err := format.Protect(started)
	require.NoError(t, err)
	require.NotEqual(t, state, again, "two states of a login share a nonce")
}

// TestLoginStateFormatBindsToTheLogin checks both ties of a state to its
// login on its own: either alone refuses the state of another one.
func TestLoginStateFormatBindsToTheLogin(t *testing.T) {
	t.Parallel()

	format := NewLoginStateFormat("ext", passingProtector{})
	key := make([]byte, loginKeyLength)
	value := base64.RawURLEncoding.EncodeToString(key)
	seal := func(boundTo, inside string) string {
		t.Helper()
		properties := auth.NewProperties()
		properties.Items[CorrelationProperty] = inside
		text, err := format.inner.Protect(properties)
		require.NoError(t, err)
		aead, err := holdLoginKey(key).aead()
		require.NoError(t, err)
		nonce := make([]byte, aead.NonceSize())
		return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(text), format.boundTo(boundTo)))
	}
	mine, others := fakeId(1000, 1), fakeId(1000, 2)
	require.NotNil(t, format.open(mine, seal(mine, mine), value))
	require.Nil(t, format.open(mine, seal(others, mine), value), "encrypted for another login")
	require.Nil(t, format.open(mine, seal(mine, others), value), "properties of another login")
}

// passingProtector is data protection that is off.
type passingProtector struct{}

func (passingProtector) Create(string) dp.DataProtector        { return passingProtector{} }
func (passingProtector) Protect(data []byte) []byte            { return data }
func (passingProtector) Unprotect(data []byte) ([]byte, error) { return data, nil }

// TestInvalidCorrelationValueIsNotLogged checks that the value of a cookie
// that does not belong to a login appears in no record.
func TestInvalidCorrelationValueIsNotLogged(t *testing.T) {
	t.Parallel()

	properties, cookie := startLoginAt(t, loginTestStart, nil)
	h, recorder := loginTestHandler(loginTestStart, "/signin-ext", nil)
	var logged bytes.Buffer
	h.Logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cookie.Value = "value-from-the-browser"
	h.Request().AddCookie(cookie)
	valid, err := h.ValidateCorrelationId(properties)
	require.NoError(t, err)
	require.False(t, valid)
	require.Contains(t, logged.String(), "did not match the expected value")
	require.NotContains(t, logged.String(), cookie.Value)
	deleted := recorder.Result().Cookies()
	require.Len(t, deleted, 1)
	require.Equal(t, cookie.Name, deleted[0].Name)
}
