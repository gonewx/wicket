// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package options

import (
	"net/http"
	"time"

	"github.com/gonewx/wicket"
)

// AuthenticationOptions Configures the login and logout views and behavior.
type AuthenticationOptions struct {
	// CookieAuthenticationScheme names the cookie scheme whose options complete the user interaction options.
	// When the cookie options of that scheme are created by name, which is left to the host's cookie handler,
	// UserInteraction.LoginUrl, LoginReturnUrlParameter and LogoutUrl are filled, where empty, from their LoginPath,
	// ReturnUrlParameter and LogoutPath.
	// If not set, auth.Options.DefaultAuthenticateScheme is used or, when that is not set either, DefaultScheme.
	// This setting does not change the scheme used for authentication at run time: to use another one the host must
	// configure the default authentication scheme (auth.Options.DefaultAuthenticateScheme or DefaultScheme).
	CookieAuthenticationScheme string

	// CookieLifetime is the cookie lifetime, written to ExpireTimeSpan of the cookie options named
	// wicket.DefaultCookieAuthenticationScheme when they are created. Wicket has no built-in cookie handler: the value
	// takes effect only if the host's cookie handler reads it from those options.
	CookieLifetime time.Duration

	// CookieSlidingExpiration tells whether the cookie expiration is sliding, written to SlidingExpiration of the cookie
	// options named wicket.DefaultCookieAuthenticationScheme when they are created. Wicket has no built-in cookie
	// handler: the value takes effect only if the host's cookie handler reads it from those options.
	CookieSlidingExpiration bool

	//  Specifies the SameSite mode for the internal authentication and temp cookie
	CookieSameSiteMode http.SameSite

	//  Indicates if user must be authenticated to accept parameters to end session endpoint. Defaults to false.
	//  <value>
	//  <c>true</c> if required; otherwise, <c>false</c>.
	//  </value>
	RequireAuthenticatedUserForSignOutMessage bool

	//  Gets or sets the name of the cookie used for the check session endpoint.
	CheckSessionCookieName string

	//  Gets or sets the domain of the cookie used for the check session endpoint. Defaults to null.
	CheckSessionCookieDomain string

	//  Gets or sets the SameSite mode of the cookie used for the check session endpoint. Defaults to SameSiteMode.None.
	CheckSessionCookieSameSiteMode http.SameSite

	//  If set, will require frame-src CSP headers being emitting on the end session callback endpoint which renders iframes to clients for front-channel sign out notification.
	RequireCspFrameSrcForSignout bool

	//  When enabled, all clients' token lifetimes (e.g. refresh tokens) will be tied to the user's session lifetime.
	//  This means when the user logs out, any revokable tokens will be removed.
	//  If using server-side sessions, expired sessions will also remove any revokable tokens, and backchannel logout will be triggered.
	//  An individual client can override this setting with its own CoordinateLifetimeWithUserSession configuration setting.
	CoordinateClientLifetimesWithUserSession bool
}

func NewAuthenticationOptions() *AuthenticationOptions {
	return &AuthenticationOptions{
		CookieLifetime:                 wicket.DefaultCookieTimeSpan,
		CheckSessionCookieName:         wicket.DefaultCheckSessionCookieName,
		CheckSessionCookieSameSiteMode: http.SameSiteNoneMode,
		RequireCspFrameSrcForSignout:   true,
	}
}
