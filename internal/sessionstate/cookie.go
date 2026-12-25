// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package sessionstate

import (
	"net/http"
	"slices"
	"strings"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
)

const (
	defaultSessionCookieName = "wicket.session"
	// sameNameSuffix keeps the state cookie apart from the session cookie when
	// the options give both the same name, as the defaults do.
	sameNameSuffix = ".state"

	// messageOverhead is the length of a message to the page beyond the client
	// id: a space, 43 characters of hash, the "=" it ended with in earlier
	// versions, a dot and 32 characters of salt.
	messageOverhead = 1 + 43 + 1 + 1 + 2*saltBytes
)

// Cookie is the state cookie: it holds the browser state of the session for
// the script of the check session page. It accompanies the session cookie and
// is never read to identify a session. It belongs to the host of the provider
// alone: it is written without a Domain, and
// AuthenticationOptions.CheckSessionCookieDomain is not used.
//
// The zero value is not usable and writes nothing.
type Cookie struct {
	name     string
	sameSite http.SameSite
	secure   bool
	usable   bool
}

// NewCookie returns the state cookie the options describe.
func NewCookie(options *config_options.WicketOptions) Cookie {
	if options == nil || options.ServerSideSessions == nil || options.Authentication == nil {
		return Cookie{}
	}
	sessions, authentication := options.ServerSideSessions, options.Authentication

	c := Cookie{name: authentication.CheckSessionCookieName, secure: sessions.CookieSecure}
	sessionCookieName := sessions.CookieName
	if sessionCookieName == "" {
		sessionCookieName = defaultSessionCookieName
	}
	if c.name == sessionCookieName {
		c.name += sameNameSuffix
	}
	switch mode := authentication.CheckSessionCookieSameSiteMode; {
	case mode == http.SameSiteLaxMode || mode == http.SameSiteStrictMode:
		c.sameSite = mode
	case c.secure:
		c.sameSite = http.SameSiteNoneMode
	default:
		// Browsers reject SameSite=None without Secure.
		c.sameSite = http.SameSiteLaxMode
	}
	c.usable = sessions.Enabled && !sessions.DisableCheckSessionState &&
		options.Endpoints != nil && options.Endpoints.EnableCheckSessionEndpoint && c.NameValid()
	return c
}

// NameValid tells whether a cookie can have the configured name.
func (c Cookie) NameValid() bool { return c.cookie("").Valid() == nil }

// Name is the name of the cookie.
func (c Cookie) Name() string { return c.name }

// Usable tells whether the cookie is written and the page can work.
func (c Cookie) Usable() bool { return c.usable }

// SameSite is the attribute the cookie is written with.
func (c Cookie) SameSite() http.SameSite { return c.sameSite }

func (c Cookie) cookie(value string) *http.Cookie {
	return &http.Cookie{Name: c.name, Value: value, Path: "/", Secure: c.secure, SameSite: c.sameSite}
}

// Write writes the state of the session. While the cookie is not usable it
// instead removes the state of another session the request carries.
func (c Cookie) Write(w http.ResponseWriter, r *http.Request, sessionID string, lifetime time.Duration) {
	if !c.usable {
		if held, matches := c.held(r, sessionID); held && !matches {
			c.Clear(w)
		}
		return
	}
	cookie := c.cookie(BrowserState(sessionID))
	cookie.MaxAge = max(1, int(lifetime.Seconds()))
	http.SetCookie(w, cookie)
}

// Sync is Write for a session the request already had: a request that carries
// the state of the session, among whatever others, leaves nothing to write.
func (c Cookie) Sync(w http.ResponseWriter, r *http.Request, sessionID string, lifetime time.Duration) {
	if _, matches := c.held(r, sessionID); !matches {
		c.Write(w, r, sessionID, lifetime)
	}
}

// Clear removes the cookie.
func (c Cookie) Clear(w http.ResponseWriter) {
	cookie := c.cookie("")
	cookie.MaxAge = -1
	cookie.Expires = time.Unix(0, 0)
	http.SetCookie(w, cookie)
}

// held tells whether the request carries the cookie, and whether one of its
// values is the state of the session.
func (c Cookie) held(r *http.Request, sessionID string) (held, matches bool) {
	if r == nil {
		return false, false
	}
	cookies := r.CookiesNamed(c.name)
	state := BrowserState(sessionID)
	return len(cookies) > 0, slices.ContainsFunc(cookies, func(cookie *http.Cookie) bool { return cookie.Value == state })
}

// PageConfig is what the check session page tells its script.
type PageConfig struct {
	// CookieName is the name of the state cookie, or "" while it is not usable
	// and the script answers every message with "error".
	CookieName string `json:"cookieName"`
	// CookieAttributes is the text of the attributes the server writes the
	// cookie with, as it follows "name=value".
	CookieAttributes string `json:"cookieAttributes"`
	// MaxMessageLength is the length of the longest message answered with
	// anything but "error".
	MaxMessageLength int `json:"maxMessageLength"`
}

// NewPageConfig returns the configuration of the page for the options.
func NewPageConfig(options *config_options.WicketOptions) PageConfig {
	var config PageConfig
	if options == nil {
		return config
	}
	if options.InputLengthRestrictions != nil {
		config.MaxMessageLength = options.InputLengthRestrictions.ClientId + messageOverhead
	}
	if c := NewCookie(options); c.usable {
		config.CookieName = c.name
		config.CookieAttributes = strings.TrimPrefix(c.cookie("").String(), c.name+"=")
	}
	return config
}
