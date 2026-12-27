// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gonewx/wicket/auth"
	cookiespkg "github.com/gonewx/wicket/cookies"
)

// RemoteLoginDeadlineProperty is the item of the state that holds the deadline
// of a remote login, in seconds since the Unix epoch.
const RemoteLoginDeadlineProperty = ".remote_deadline"

const (
	// maxUnfinishedLogins is how many unfinished logins a browser keeps.
	maxUnfinishedLogins = 20
	// maxRemovedLogins is how many of them one response gives up, so that
	// its header stays small.
	maxRemovedLogins = 10
	// maxLoginTimeLimit is the longest time a login may take. Browsers keep no
	// cookie for longer (RFC 6265bis).
	maxLoginTimeLimit = 400 * 24 * time.Hour

	// loginStartDigits is the length of the start time of a login in front of
	// its correlation id: milliseconds since the Unix epoch.
	loginStartDigits = 13
	// maxLoginStart is the latest start time of that length.
	maxLoginStart = 9999999999999
	// invalidLoginValue stands in for the value of a correlation cookie that
	// is not valid.
	invalidLoginValue = "(invalid)"
)

var (
	// ErrRemoteLoginExpired reports a remote login that came back after
	// RemoteAuthenticationTimeout, or whose state has no deadline.
	ErrRemoteLoginExpired = errors.New("the remote login has expired")

	// ErrInvalidRemoteAuthenticationTimeout reports that a remote login cannot
	// be started because RemoteAuthenticationTimeout is zero or negative.
	ErrInvalidRemoteAuthenticationTimeout = errors.New("RemoteAuthenticationTimeout must be positive")
)

// loginTimeLimit is RemoteAuthenticationTimeout, bounded so that a host can
// set any duration for "no limit".
func (h *RemoteHandler[T]) loginTimeLimit() time.Duration {
	return min(h.Options.RemoteAuthenticationTimeout(), maxLoginTimeLimit)
}

// startLogin completes and writes the correlation cookie of the login that
// properties start: it dates the correlation id, sets the deadline, makes the
// key of the login, bounds the lifetime of the cookie and gives up the oldest
// logins beyond the limit.
func (h *RemoteHandler[T]) startLogin(properties *auth.Properties, cookie *http.Cookie) error {
	limit := h.loginTimeLimit()
	if limit <= 0 {
		properties.SetString(CorrelationProperty, nil)
		return ErrInvalidRemoteAuthenticationTimeout
	}
	now := h.Clock.Now()

	start := min(max(now.UnixMilli(), 0), maxLoginStart)
	id := fmt.Sprintf("%0*d", loginStartDigits, start) + properties.Items[CorrelationProperty]
	properties.SetString(CorrelationProperty, &id)
	deadline := strconv.FormatInt(roundUpToSecond(now.Add(limit)), 10)
	properties.SetString(RemoteLoginDeadlineProperty, &deadline)

	key, err := newLoginKey(properties)
	if err != nil {
		return err
	}
	options := h.correlationCookieOptions()
	cookie.Value = key
	cookie.Name = h.Options.CorrelationCookie().Name() + id
	cookie.Path = options.Path
	cookie.HttpOnly = options.HttpOnly
	lifetime := limit
	if options.MaxAge != nil && *options.MaxAge > 0 {
		lifetime = min(lifetime, *options.MaxAge)
	} else if options.Expires != nil && options.Expires.After(now) {
		lifetime = min(lifetime, options.Expires.Sub(now))
	}
	cookie.MaxAge = int((lifetime + time.Second - 1) / time.Second)

	h.giveUpOldestLogins(cookie.Name, maxUnfinishedLogins-1)
	http.SetCookie(h.Response(), cookie)
	return nil
}

// finishLogin returns the correlation cookie of the login that comes back with
// properties. Its value is CorrelationMarker when the cookie is valid and a
// fixed text when it is not, so the value itself reaches neither the caller
// nor a log. A login that is over, or whose state has no deadline, yields
// ErrRemoteLoginExpired.
func (h *RemoteHandler[T]) finishLogin(properties *auth.Properties, cookieName string) (*http.Cookie, error) {
	deadline, parseErr := strconv.ParseInt(properties.Items[RemoteLoginDeadlineProperty], 10, 64)
	delete(properties.Items, RemoteLoginDeadlineProperty)

	h.giveUpOldestLogins(cookieName, maxUnfinishedLogins)

	cookie, err := h.Request().Cookie(cookieName)
	if parseErr != nil || roundUpToSecond(h.Clock.Now()) > deadline {
		if err == nil {
			h.removeCorrelationCookie(cookieName, h.correlationCookieOptions().Path)
		}
		return nil, ErrRemoteLoginExpired
	}
	if err != nil {
		return nil, err
	}
	value := invalidLoginValue
	if isLoginValue(cookie.Value) {
		value = CorrelationMarker
	}
	return &http.Cookie{Name: cookieName, Value: value}, nil
}

// roundUpToSecond returns the first full second since the Unix epoch that is
// not before t.
func roundUpToSecond(t time.Time) int64 {
	seconds := t.Unix()
	if t.Nanosecond() > 0 {
		seconds++
	}
	return seconds
}

// correlationCookieOptions are the attributes of the correlation cookie. It is
// sent to the callback path only, unless the host set a Path, and always
// hidden from scripts. A name with the __Host- prefix requires the Path "/"
// (RFC 6265bis, section 4.1.3.2). The options may be shared by requests that
// run at the same time, so the builder is not changed.
func (h *RemoteHandler[T]) correlationCookieOptions() *cookiespkg.Options {
	builder := h.Options.CorrelationCookie()
	options := builder.BuildWithExpires(h.Request(), h.Clock.Now())
	options.HttpOnly = true
	if builder.Path() != "" {
		return options
	}
	const hostPrefix = "__Host-"
	name := builder.Name()
	switch {
	case len(name) >= len(hostPrefix) && strings.EqualFold(name[:len(hostPrefix)], hostPrefix):
		options.Path = "/"
	case FeatureFrom(h.Request().Context()) == nil && h.Options.CallbackPath() != "":
		options.Path = EncodeCallbackPath(h.Options.CallbackPath())
	}
	return options
}

// unfinishedLogin is a correlation cookie of an earlier login.
type unfinishedLogin struct {
	name string
	// start is when the login started, in milliseconds since the Unix epoch.
	// It is -1 for a cookie of an earlier version, which does not tell.
	start int64
}

// giveUpOldestLogins removes the correlation cookies of the oldest logins
// beyond keep, at most maxRemovedLogins of them. The cookie named current is
// neither counted nor removed. Only the start time decides, not the order the
// browser sends the cookies in (RFC 6265, section 4.2.2).
func (h *RemoteHandler[T]) giveUpOldestLogins(current string, keep int) {
	prefix := h.Options.CorrelationCookie().Name()
	var logins []unfinishedLogin
	for _, cookie := range h.Request().Cookies() {
		id, found := strings.CutPrefix(cookie.Name, prefix)
		if !found || cookie.Name == current || !isLoginValue(cookie.Value) {
			continue
		}
		login := unfinishedLogin{name: cookie.Name, start: -1}
		if start, ok := loginStart(id); ok {
			login.start = start
		} else if !isRandomKey(id) {
			continue
		}
		logins = append(logins, login)
	}
	slices.SortFunc(logins, func(a, b unfinishedLogin) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.name, b.name))
	})
	logins = slices.Compact(logins)
	if len(logins) <= keep {
		return
	}

	path := h.correlationCookieOptions().Path
	for _, login := range logins[:min(len(logins)-keep, maxRemovedLogins)] {
		h.removeCorrelationCookie(login.name, path)
		if login.start < 0 && path != "/" {
			// Earlier versions wrote some of their cookies with the Path "/".
			h.removeCorrelationCookie(login.name, "/")
		}
	}
}

// removeCorrelationCookie makes the browser delete a correlation cookie.
func (h *RemoteHandler[T]) removeCorrelationCookie(name string, path string) {
	options := h.correlationCookieOptions()
	http.SetCookie(h.Response(), &http.Cookie{
		Name:     name,
		Domain:   options.Domain,
		Path:     path,
		MaxAge:   -1,
		HttpOnly: options.HttpOnly,
		Secure:   options.Secure,
		SameSite: options.SameSite,
	})
}

// loginStart reads the start time of a login from its correlation id. It
// reports false when id is not one that startLogin makes.
func loginStart(id string) (int64, bool) {
	if len(id) <= loginStartDigits || !isRandomKey(id[loginStartDigits:]) {
		return 0, false
	}
	digits := id[:loginStartDigits]
	if strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	start, err := strconv.ParseInt(digits, 10, 64)
	return start, err == nil
}

// isLoginValue reports whether value is one a correlation cookie has: a login
// key, or the marker of earlier versions.
func isLoginValue(value string) bool { return isRandomKey(value) || value == CorrelationMarker }

// isRandomKey reports whether text is 32 bytes in base64url without padding.
func isRandomKey(text string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(text)
	return err == nil && len(decoded) == loginKeyLength && len(text) == base64.RawURLEncoding.EncodedLen(loginKeyLength)
}
