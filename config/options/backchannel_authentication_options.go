// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package options

import (
	"net/http"
	"slices"
	"time"

	"github.com/gonewx/wicket/dynamicscheme"
)

type BackchannelAuthenticationOptions struct {
	// Enabled is not read anywhere and has no effect: the CIBA endpoint is
	// served or not whatever it holds.
	//
	// Deprecated: Use Endpoints.EnableBackchannelAuthenticationEndpoint to
	// switch the backchannel authentication endpoint on or off.
	Enabled bool
	// AllowedDeliveryModes lists the token delivery modes clients may use. The
	// supported values are "poll" and "ping"; any other value, "push" included,
	// has no effect. See EffectiveDeliveryModes.
	AllowedDeliveryModes      []string
	DefaultRequestLifetime    int
	DefaultPollingInterval    int
	SlowDownIntervalIncrement int
	// UserCodeParameterSupported has discovery advertise the user_code
	// parameter. The server does not know the codes of the users: set it only
	// with a user validator of the host that checks
	// BackchannelAuthenticationUserValidationContext.UserCode.
	UserCodeParameterSupported bool
}

func NewBackchannelAuthenticationOptions() *BackchannelAuthenticationOptions {
	return &BackchannelAuthenticationOptions{
		Enabled:                   true,
		AllowedDeliveryModes:      []string{"poll"},
		DefaultRequestLifetime:    300,
		DefaultPollingInterval:    5,
		SlowDownIntervalIncrement: 5,
	}
}

// EffectiveDeliveryModes returns the supported modes of AllowedDeliveryModes,
// "poll" and "ping", in the configured order and without repetitions. The
// backchannel authentication endpoint accepts exactly these and discovery
// advertises them; while there is none, every CIBA request is refused and
// discovery does not advertise CIBA.
func (o *BackchannelAuthenticationOptions) EffectiveDeliveryModes() []string {
	if o == nil {
		return nil
	}
	var modes []string
	for _, mode := range o.AllowedDeliveryModes {
		if (mode == "poll" || mode == "ping") && !slices.Contains(modes, mode) {
			modes = append(modes, mode)
		}
	}
	return modes
}

type MutualTlsOptions struct {
	Enabled    bool
	DomainName string
}

func NewMutualTlsOptions() *MutualTlsOptions {
	return &MutualTlsOptions{Enabled: false}
}

// DynamicProviderOptions configures runtime authentication scheme providers. It
// is off by default; when enabled the scheme provider merges runtime providers
// resolved from the store with the static registry. The injected seams
// (StorageProvider, Clock) fall back to safe defaults when left nil. Business
// packages do not read the environment; a host loads configuration and injects
// it here.
type DynamicProviderOptions struct {
	// Enabled turns on runtime dynamic provider resolution.
	Enabled bool
	// StorageProvider persists provider records; nil uses an in-memory store.
	StorageProvider dynamicscheme.ProviderStore
	// Clock is the injected time source for cache expiry; nil uses the default
	// clock.
	Clock dynamicscheme.Clock
	// CacheTTL bounds how long a resolved provider snapshot is reused. A
	// non-positive value disables caching.
	CacheTTL time.Duration
}

func NewDynamicProviderOptions() *DynamicProviderOptions {
	return &DynamicProviderOptions{Enabled: false}
}

type ServerSideSessionOptions struct {
	Enabled         bool
	SessionLifetime time.Duration
	// ExpiredSessionRetention is how long the session cookie outlives the
	// session record it names, so that a browser keeps pointing at its
	// expired session for that long: the same subject signing in again then
	// continues the session, and another subject signing in revokes its
	// grants. It takes effect only while the grants of a browser session are
	// revoked when another subject signs in on it (the session grant
	// revocation is on); otherwise the session cookie lives for
	// SessionLifetime. A value <= 0 means SessionLifetime. Hosts reclaiming
	// expired sessions with DeleteExpired should use a cutoff no later than
	// now minus this retention.
	ExpiredSessionRetention time.Duration
	CookieName              string
	// CookieSecure marks the session cookie Secure so browsers only send it
	// over TLS. Defaults to true: all user-facing OIDC endpoints require TLS
	// (OIDC Core 1.0 §16.17). Override to false only for plain-HTTP local
	// development.
	CookieSecure bool
	// CookieSameSite controls the session cookie SameSite attribute. Defaults
	// to None so the cookie is sent when the OP authorize endpoint is loaded
	// in a cross-site hidden iframe during silent renew (OIDC Session
	// Management 1.0). None requires Secure to be set. Deployments without
	// iframe-based renew may tighten this to Lax.
	CookieSameSite http.SameSite
	// DisableCheckSessionState switches the check session page off without
	// affecting sid or back-channel logout. It suits
	//   - the first step of an upgrade without downtime from a version that
	//     did not write the state cookie: an instance of that version does not
	//     clear the cookie at logout, so no instance may write it before they
	//     have all stopped;
	//   - a host with its own UserSession, which writes no state cookie;
	//   - a host that does not want a cookie scripts can read.
	// While it is set, the state cookie is not written, and one that does not
	// belong to the current session is cleared, as it is at logout; one that
	// does is kept until it expires. The page is still served and answers
	// every message with error, discovery does not advertise
	// check_session_iframe, and authorization responses still carry
	// session_state. Defaults to false.
	//
	// The state cookie holds a value derived from the session id for the
	// script of the page to read. It never carries a Domain attribute:
	// AuthenticationOptions.CheckSessionCookieDomain has no effect.
	DisableCheckSessionState bool
}

func NewServerSideSessionOptions() *ServerSideSessionOptions {
	return &ServerSideSessionOptions{
		Enabled:         false,
		SessionLifetime: 14 * 24 * time.Hour,
		CookieName:      "wicket.session",
		CookieSecure:    true,
		CookieSameSite:  http.SameSiteNoneMode,
	}
}
