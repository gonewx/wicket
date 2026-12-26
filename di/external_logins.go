// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	cookiespkg "github.com/gonewx/wicket/cookies"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
)

// externalLoginCookieName is the name of the correlation cookies of the
// logins added to the configuration. Browsers accept the prefix only from the
// host itself over a secure connection (RFC 6265bis, section 4.1.3.2).
const externalLoginCookieName = "__Host-wicket.Correlation."

// externalLogin is a login at an external provider. Exactly one of the
// functions is set.
type externalLogin struct {
	scheme   string
	google   func(*google.Options)
	facebook func(*facebook.Options)
	oauth    func(*oauthcore.Options)
}

func (l *externalLogin) handlerType() string {
	switch {
	case l.google != nil:
		return "google"
	case l.facebook != nil:
		return "facebook"
	default:
		return "oauth"
	}
}

// externalLoginOptions are the options every kind of login has.
type externalLoginOptions interface {
	Validate() error
	AuthorizationEndpoint() string
	TokenEndpoint() string
	UserInformationEndpoint() string
	StateDataFormat() authcore.SecureDataFormat[auth.Properties]
	CallbackPath() string
	SignInScheme() string
	SetSignInScheme(string)
	RemoteAuthenticationTimeout() time.Duration
	BackchannelTimeout() time.Duration
	Backchannel() *http.Client
	CorrelationCookie() cookiespkg.Builder
	Events() any
}

// AddGoogleLogin adds a login with Google under the name of an authentication
// scheme, wicket.GoogleAuthenticationScheme for example. configure sets at
// least the client id and the client secret. Add several logins with
// different names, callback paths and credentials to use several accounts.
//
// The scheme is registered by Freeze. The login signs in to
// wicket.ExternalCookieAuthenticationScheme unless configure changes it.
//
// configure is called by Freeze and again for every request, also by several
// requests at the same time. It has to set the same values every time, because
// only Freeze compares the logins with each other. Let it only set options:
// read secrets, and make an http.Client or http.RoundTripper, before, and
// share them. They stay open when a request ends.
//
// Freeze panics when a credential is missing or the options are not usable.
func (c *ServerConfig) AddGoogleLogin(scheme string, configure func(*google.Options)) {
	c.mustBeMutable("AddGoogleLogin")
	c.addExternalLogin("AddGoogleLogin", configure == nil, &externalLogin{scheme: scheme, google: configure})
}

// AddFacebookLogin adds a login with Facebook. See AddGoogleLogin.
func (c *ServerConfig) AddFacebookLogin(scheme string, configure func(*facebook.Options)) {
	c.mustBeMutable("AddFacebookLogin")
	c.addExternalLogin("AddFacebookLogin", configure == nil, &externalLogin{scheme: scheme, facebook: configure})
}

// AddOAuthLogin adds a login with another OAuth 2.0 provider. configure sets
// the client id, the client secret, the callback path and the addresses of the
// authorization and token endpoints as well. PKCE is on unless configure turns
// it off. See AddGoogleLogin.
//
// The handler does not ask for the user: do that in OnCreatingTicket with
// oauthcore.SendBackchannel and add the identifier the provider has for the
// user as a NameIdentifier or sub claim, a string. Without it the login fails
// and nobody is signed in.
func (c *ServerConfig) AddOAuthLogin(scheme string, configure func(*oauthcore.Options)) {
	c.mustBeMutable("AddOAuthLogin")
	c.addExternalLogin("AddOAuthLogin", configure == nil, &externalLogin{scheme: scheme, oauth: configure})
}

func (c *ServerConfig) addExternalLogin(method string, noConfigure bool, login *externalLogin) {
	switch login.scheme {
	case wicket.DefaultCookieAuthenticationScheme, wicket.ExternalCookieAuthenticationScheme,
		wicket.JwtBearerAuthenticationScheme, wicket.LocalIdentityProvider:
		panic(fmt.Sprintf("%s: the scheme name %q has another use", method, login.scheme))
	}
	if login.scheme == "" || strings.TrimSpace(login.scheme) != login.scheme ||
		!utf8.ValidString(login.scheme) || strings.ContainsFunc(login.scheme, unicode.IsControl) {
		panic(fmt.Sprintf("%s: the scheme name %q is empty, has white space around it or holds a character that cannot be used", method, login.scheme))
	}
	if login.scheme == wicket.GoogleAuthenticationScheme && login.google == nil && !noConfigure ||
		login.scheme == wicket.FacebookAuthenticationScheme && login.facebook == nil && !noConfigure {
		panic(fmt.Sprintf("%s: the scheme name %q belongs to another provider", method, login.scheme))
	}
	if noConfigure {
		panic(fmt.Sprintf("%s: configure of scheme %q is nil", method, login.scheme))
	}
	if c.externalLogin(login.scheme) != nil {
		panic(fmt.Sprintf("%s: a login with the scheme name %q was added before", method, login.scheme))
	}
	c.externalLogins = append(c.externalLogins, login)
}

func (c *ServerConfig) externalLogin(scheme string) *externalLogin {
	for _, login := range c.externalLogins {
		if login.scheme == scheme {
			return login
		}
	}
	return nil
}

// externalLoginContainer is what Freeze needs from the container.
type externalLoginContainer struct {
	schemes   *authcore.SchemeProvider
	endpoints []*hosting.Endpoint
	google    optspkg.OptionsFactory[*google.Options]
	facebook  optspkg.OptionsFactory[*facebook.Options]
	oauth     optspkg.OptionsFactory[*oauthcore.Options]
}

func (b *externalLoginContainer) options(login *externalLogin) (externalLoginOptions, error) {
	switch {
	case login.google != nil:
		return b.google.Create(login.scheme)
	case login.facebook != nil:
		return b.facebook.Create(login.scheme)
	default:
		return b.oauth.Create(login.scheme)
	}
}

// servesPath reports whether an endpoint of the server, enabled or not, has the
// path. The metadata of an issuer with a path is served below the route of the
// authorization server metadata (RFC 8414, section 3.1).
func (b *externalLoginContainer) servesPath(path string) bool {
	if strings.HasPrefix(strings.ToLower(path), wicket.ProtocolRoutePathsAuthorizationServerMetadata+"/") {
		return true
	}
	return slices.ContainsFunc(b.endpoints, func(endpoint *hosting.Endpoint) bool {
		return strings.EqualFold(endpoint.Path, path)
	})
}

// requireExternalLogins checks the logins added to the configuration and
// registers their schemes.
func (c *ServerConfig) requireExternalLogins(logger *slog.Logger) {
	b := c.externalLoginContainer
	if b == nil {
		if len(c.externalLogins) > 0 {
			panic("external logins need the ServerConfig of a container: use Root.ServerConfig")
		}
		return
	}
	c.warnUnconfiguredExternalSchemes(b, logger)

	callbacks := map[string]string{}
	for _, login := range c.externalLogins {
		if c.AuthenticationHandlerProvider(login.scheme) != nil {
			panic(fmt.Sprintf("external login %q: SetAuthenticationHandlerProvider is called for the same scheme; use one of them", login.scheme))
		}
		if registered := b.schemes.GetScheme(login.scheme); registered != nil && !registered.HandlesRequests {
			panic(fmt.Sprintf("external login %q: the scheme is registered with auth.NewScheme and would not receive its callback; do not register it", login.scheme))
		}
		options, err := b.options(login)
		if err != nil {
			panic(fmt.Sprintf("external login %q: %v", login.scheme, err))
		}
		if other, taken := callbacks[options.CallbackPath()]; taken {
			panic(fmt.Sprintf("external logins %q and %q have the same CallbackPath %q", other, login.scheme, options.CallbackPath()))
		}
		callbacks[options.CallbackPath()] = login.scheme
		if options.CallbackPath() == "/" {
			panic(fmt.Sprintf("external login %q: the CallbackPath must not be \"/\", which would take over the start page", login.scheme))
		}
		if b.servesPath(options.CallbackPath()) {
			panic(fmt.Sprintf("external login %q: the CallbackPath %q is the path of an endpoint of the server", login.scheme, options.CallbackPath()))
		}
		if c.isExternalLoginScheme(options.SignInScheme()) {
			panic(fmt.Sprintf("external login %q: the SignInScheme %q is an external login, which cannot sign users in", login.scheme, options.SignInScheme()))
		}
		c.warnExternalSignInScheme(b.schemes, login.scheme, options.SignInScheme(), logger)
		warnCorrelationCookie(login.scheme, options.CorrelationCookie(), logger)
	}
	for _, login := range c.externalLogins {
		b.schemes.TryAddScheme(auth.NewRequestHandlerScheme(login.scheme, login.handlerType()))
	}
}

// isExternalLoginScheme reports whether the scheme is a login added to the
// configuration, or the built-in Google or Facebook handler.
func (c *ServerConfig) isExternalLoginScheme(scheme string) bool {
	builtIn := scheme == wicket.GoogleAuthenticationScheme || scheme == wicket.FacebookAuthenticationScheme
	return c.externalLogin(scheme) != nil || builtIn && c.AuthenticationHandlerProvider(scheme) == nil
}

// warnUnconfiguredExternalSchemes reports a scheme the host registered for the
// built-in Google or Facebook handler, which has no credentials.
func (c *ServerConfig) warnUnconfiguredExternalSchemes(b *externalLoginContainer, logger *slog.Logger) {
	for _, builtIn := range [][2]string{
		{wicket.GoogleAuthenticationScheme, "AddGoogleLogin"},
		{wicket.FacebookAuthenticationScheme, "AddFacebookLogin"},
	} {
		scheme, method := builtIn[0], builtIn[1]
		if b.schemes.GetScheme(scheme) == nil || !c.isExternalLoginScheme(scheme) || c.externalLogin(scheme) != nil {
			continue
		}
		logger.Warn("an authentication scheme is registered without credentials: every login with it fails, and the next version will refuse to start; add the login with the given method, or do not register the scheme",
			slog.String("scheme", scheme), slog.String("method", method))
	}
}

// warnCorrelationCookie reports settings of the cookie that only work over
// HTTPS while the cookie is also written without Secure over HTTP.
func warnCorrelationCookie(scheme string, cookie cookiespkg.Builder, logger *slog.Logger) {
	if cookie.SecurePolicy() == cookiespkg.CookieSecurePolicyAlways {
		return
	}
	if hasHostPrefix(cookie.Name()) {
		logger.Warn("browsers refuse a correlation cookie with the __Host- prefix that is not Secure: logins over HTTP fail; use CookieSecurePolicyAlways, or change the name as well", slog.String("scheme", scheme))
	}
	if cookie.SameSite() == http.SameSiteNoneMode {
		logger.Warn("browsers refuse a correlation cookie with SameSite=None that is not Secure: logins over HTTP fail; use CookieSecurePolicyAlways, or http.SameSiteLaxMode as well", slog.String("scheme", scheme))
	}
}

func hasHostPrefix(name string) bool {
	const prefix = "__Host-"
	return len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
}

// builtInSchemes are the names SetAuthenticationHandlerProvider works for.
var builtInSchemes = []string{
	wicket.DefaultCookieAuthenticationScheme,
	wicket.ExternalCookieAuthenticationScheme,
	wicket.GoogleAuthenticationScheme,
	wicket.FacebookAuthenticationScheme,
	wicket.JwtBearerAuthenticationScheme,
}

// warnExternalSignInScheme reports a sign-in scheme that cannot take the
// identity. The host may still answer the callback in OnTicketReceived. The
// container knows the handlers of the host under the built-in names only.
func (c *ServerConfig) warnExternalSignInScheme(schemes *authcore.SchemeProvider, scheme, signIn string, logger *slog.Logger) {
	switch {
	case schemes.GetScheme(signIn) == nil:
		logger.Warn("the SignInScheme of an external login is not registered: no login can complete; call SchemeProvider.AddScheme", slog.String("scheme", scheme), slog.String("signInScheme", signIn))
	case !slices.Contains(builtInSchemes, signIn):
		logger.Warn("the SignInScheme of an external login has a name no handler can be set for: no login can complete; use wicket.ExternalCookieAuthenticationScheme", slog.String("scheme", scheme), slog.String("signInScheme", signIn))
	case c.AuthenticationHandlerProvider(signIn) == nil:
		logger.Warn("the SignInScheme of an external login has no handler: no login can complete; call SetAuthenticationHandlerProvider", slog.String("scheme", scheme), slog.String("signInScheme", signIn))
	}
}

// configureExternalLogin sets the options that differ from those of a handler
// built by hand, lets the host set its own, and refuses what would switch off
// a protection. The state format is judged here because the container fills in
// the default one afterwards.
func configureExternalLogin[T externalLoginOptions](options T, configure func(T)) error {
	options.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
	options.CorrelationCookie().SetName(externalLoginCookieName)
	options.CorrelationCookie().SetSecurePolicy(cookiespkg.CookieSecurePolicyAlways)
	configure(options)

	if options.StateDataFormat() != nil {
		return errors.New("StateDataFormat must not be set")
	}
	if options.Backchannel() == nil && options.BackchannelTimeout() <= 0 {
		return errors.New("BackchannelTimeout must be positive")
	}
	return nil
}

// validateExternalLogin checks the options the host has set for a login. An error
// names the option but holds no value of it.
func validateExternalLogin(scheme string, options externalLoginOptions, eventsUsable bool, userInformation bool) error {
	if err := options.Validate(); err != nil {
		return err
	}
	endpoints := []struct {
		name, value string
		required    bool
	}{
		{"AuthorizationEndpoint", options.AuthorizationEndpoint(), true},
		{"TokenEndpoint", options.TokenEndpoint(), true},
		{"UserInformationEndpoint", options.UserInformationEndpoint(), userInformation},
	}
	for _, endpoint := range endpoints {
		if (endpoint.required || endpoint.value != "") && !isProviderEndpoint(endpoint.value) {
			return fmt.Errorf("%s must be an absolute https address (http only for a loopback host)", endpoint.name)
		}
	}
	if options.RemoteAuthenticationTimeout() <= 0 {
		return authcore.ErrInvalidRemoteAuthenticationTimeout
	}
	if options.SignInScheme() == scheme || options.SignInScheme() == "" {
		return errors.New("SignInScheme must name another scheme")
	}
	if !eventsUsable {
		return fmt.Errorf("SetEvents was called with a value of type %T, which the handler cannot use", options.Events())
	}
	return validateCorrelationCookie(options.CorrelationCookie())
}

func validateCorrelationCookie(cookie cookiespkg.Builder) error {
	if (&http.Cookie{Name: cookie.Name() + "x"}).Valid() != nil || strings.TrimSpace(cookie.Name()) == "" {
		return errors.New("the name of CorrelationCookie is not usable")
	}
	if cookie.SecurePolicy() == cookiespkg.CookieSecurePolicyNone {
		return errors.New("the SecurePolicy of CorrelationCookie must not be CookieSecurePolicyNone")
	}
	if hasHostPrefix(cookie.Name()) && cookie.Path() != "" && cookie.Path() != "/" {
		return errors.New("a CorrelationCookie with the __Host- prefix must not have a Path")
	}
	return nil
}

// isProviderEndpoint reports whether credentials may be sent to address
// (RFC 6749, sections 3.1 and 3.2).
func isProviderEndpoint(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(parsed.Hostname())
		return strings.EqualFold(parsed.Hostname(), "localhost") || ip != nil && ip.IsLoopback()
	}
	return false
}

// externalLoginSource makes the handlers of the logins in the configuration.
type externalLoginSource struct{ config *ServerConfig }

func (s externalLoginSource) NewHandler(p godi.Provider, scheme string) auth.Handler {
	login := s.config.externalLogin(scheme)
	if login == nil {
		return nil
	}
	logger, clock := godi.GetRequired[*slog.Logger](p), godi.GetRequired[services.SystemClock](p)
	switch {
	case login.google != nil:
		return google.NewHandler(godi.GetRequired[optspkg.OptionsMonitor[*google.Options]](p), logger, clock)
	case login.facebook != nil:
		return facebook.NewHandler(godi.GetRequired[optspkg.OptionsMonitor[*facebook.Options]](p), logger, clock)
	default:
		return newOAuthLoginHandler(godi.GetRequired[optspkg.OptionsMonitor[*oauthcore.Options]](p), logger, clock)
	}
}

// googleLoginOptions configures and checks the options of the Google logins.
type googleLoginOptions struct{ config *ServerConfig }

func (o googleLoginOptions) login(name string) func(*google.Options) {
	if login := o.config.externalLogin(name); login != nil {
		return login.google
	}
	return nil
}

func (googleLoginOptions) Configure(*google.Options) error { return nil }

// ConfigureWithName also checks the options. A second validator in the container
// would take the place of the one the handler has.
func (o googleLoginOptions) ConfigureWithName(name string, options *google.Options) error {
	configure := o.login(name)
	if configure == nil {
		return nil
	}
	if err := configureExternalLogin(options, configure); err != nil {
		return err
	}
	return validateExternalLogin(name, options, usableEvents[*google.Options](options.Events()), true)
}

// facebookLoginOptions configures and checks the options of the Facebook logins.
type facebookLoginOptions struct{ config *ServerConfig }

func (o facebookLoginOptions) login(name string) func(*facebook.Options) {
	if login := o.config.externalLogin(name); login != nil {
		return login.facebook
	}
	return nil
}

func (facebookLoginOptions) Configure(*facebook.Options) error { return nil }

// ConfigureWithName also checks the options. A second validator in the container
// would take the place of the one the handler has.
func (o facebookLoginOptions) ConfigureWithName(name string, options *facebook.Options) error {
	configure := o.login(name)
	if configure == nil {
		return nil
	}
	if err := configureExternalLogin(options, configure); err != nil {
		return err
	}
	return validateExternalLogin(name, options, usableEvents[*facebook.Options](options.Events()), true)
}

// oauthLoginOptions configures and checks the options of the other OAuth 2.0 logins.
type oauthLoginOptions struct{ config *ServerConfig }

func (o oauthLoginOptions) login(name string) func(*oauthcore.Options) {
	if login := o.config.externalLogin(name); login != nil {
		return login.oauth
	}
	return nil
}

func (oauthLoginOptions) Configure(*oauthcore.Options) error { return nil }

func (o oauthLoginOptions) ConfigureWithName(name string, options *oauthcore.Options) error {
	if configure := o.login(name); configure != nil {
		options.SetUsePkce(true)
		return configureExternalLogin(options, configure)
	}
	return nil
}

func (o oauthLoginOptions) Validate(name string, options *oauthcore.Options) error {
	if o.login(name) == nil {
		return nil
	}
	if err := validateExternalLogin(name, options, usableEvents[*oauthcore.Options](options.Events()), false); err != nil {
		return err
	}
	// The default OnCreatingTicket cannot be told from one of the host. The
	// handler refuses the logins in which it has not identified the user.
	if events, ok := options.Events().(*oauthcore.Events[*oauthcore.Options]); !ok || events.OnCreatingTicket == nil {
		return errors.New("OnCreatingTicket must be set with SetEvents, to identify the user")
	}
	return nil
}

// oauthLoginDefaults fills in the options of the other OAuth 2.0 logins after
// the host has set its own. Options of any other name are left alone: a host
// may take them from the container for a handler of its own.
type oauthLoginDefaults struct {
	login oauthLoginOptions
	fill  optspkg.PostConfigureOptions[*oauthcore.Options]
}

func (d oauthLoginDefaults) PostConfigure(name string, options *oauthcore.Options) error {
	if d.login.login(name) == nil {
		return nil
	}
	return d.fill.PostConfigure(name, options)
}

// usableEvents reports whether a handler with options of type T can use events.
func usableEvents[T oauth.Options[T]](events any) bool {
	typed, ok := events.(*oauthcore.Events[T])
	return events == nil || ok && typed != nil && typed.RemoteEvents != nil
}
