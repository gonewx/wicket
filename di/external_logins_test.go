// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/gonewx/wicket/claims"
	cookiespkg "github.com/gonewx/wicket/cookies"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/services"
)

// sharedTransport counts how often it is used and closed.
type sharedTransport struct {
	used, closed atomic.Int32
}

func (s *sharedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.used.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}
func (s *sharedTransport) Close() error { s.closed.Add(1); return nil }

func atProvider(p *loginProvider, o interface {
	SetClientId(string)
	SetClientSecret(string)
	SetAuthorizationEndpoint(string)
	SetTokenEndpoint(string)
	SetUserInformationEndpoint(string)
}, id string) {
	o.SetClientId(id)
	o.SetClientSecret(loginSecret)
	o.SetAuthorizationEndpoint(p.URL + "/authorize")
	o.SetTokenEndpoint(p.URL + "/token")
	o.SetUserInformationEndpoint(p.URL + "/me")
}

// createUser is the OnCreatingTicket of a provider without a handler of its own.
func createUser(ctx *oauthcore.CreatingTicketContext[*oauthcore.Options]) error {
	request, err := http.NewRequest(http.MethodGet, ctx.Options.UserInformationEndpoint(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+ctx.AccessToken())
	response, err := oauthcore.SendBackchannel(ctx.Request.Context(), ctx.Backchannel, request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK || !json.Valid(body) {
		return fmt.Errorf("the user cannot be read: status %d", response.StatusCode)
	}
	ctx.RunClaimActionsWithData(string(body))
	if ctx.Identity().FindFirst(claims.NameIdentifier) == nil {
		return fmt.Errorf("the user has no id")
	}
	return nil
}

func TestExternalLoginsSucceed(t *testing.T) {
	t.Parallel()
	provider, shared := newLoginProvider(t), &sharedTransport{}
	h := newLoginHost(t, func(root *di.Root) {
		cfg := root.ServerConfig()
		cfg.AddGoogleLogin(wicket.GoogleAuthenticationScheme, func(o *google.Options) {
			atProvider(provider, o, "google-one")
			o.SetBackchannelHttpHandler(shared)
		})
		cfg.AddGoogleLogin("Google-Two", func(o *google.Options) {
			atProvider(provider, o, "google-two")
			o.SetCallbackPath("/signin-google-two")
			o.SetBackchannel(&http.Client{Transport: shared})
		})
		cfg.AddFacebookLogin(wicket.FacebookAuthenticationScheme, func(o *facebook.Options) { atProvider(provider, o, "facebook-one") })
		cfg.AddOAuthLogin("GitHub", func(o *oauthcore.Options) {
			atProvider(provider, o, "github-one")
			o.SetCallbackPath("/signin-github")
			o.AddClaimAction(oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "id"))
			events := oauthcore.NewEvents[*oauthcore.Options]()
			events.OnCreatingTicket = createUser
			o.SetEvents(events)
		})
	})
	h.serve(t)

	logins := []struct{ scheme, callback, client string }{
		{wicket.GoogleAuthenticationScheme, "/signin-google", "google-one"},
		{"Google-Two", "/signin-google-two", "google-two"},
		{wicket.FacebookAuthenticationScheme, "/signin-facebook", "facebook-one"},
		{"GitHub", "/signin-github", "github-one"},
	}
	for _, login := range logins {
		started, finished, body := h.login(t, login.scheme, login.callback)
		require.Equal(t, 302, finished.StatusCode, "%s: %s %s", login.scheme, body, h.logs)
		require.Equal(t, "/done", finished.Header.Get("Location"), h.logs.String())
		at, _ := started.Location()
		require.Equal(t, login.client, at.Query().Get("client_id"))
		require.Equal(t, h.server.URL+login.callback, at.Query().Get("redirect_uri"))

		require.Len(t, started.Cookies(), 1)
		cookie := started.Cookies()[0]
		require.True(t, strings.HasPrefix(cookie.Name, "__Host-wicket.Correlation."), cookie.Name)
		require.True(t, cookie.Secure && cookie.HttpOnly && cookie.Path == "/" && cookie.Domain == "")
		require.Equal(t, 900, cookie.MaxAge)

		user := h.tickets.last[wicket.ExternalCookieAuthenticationScheme]
		require.Equal(t, "provider-user", user.FindFirst(claims.NameIdentifier).Value)
		require.Equal(t, login.scheme, user.FindFirst(claims.NameIdentifier).Issuer)
		form := provider.forms[len(provider.forms)-1]
		require.Equal(t, login.client, form.Get("client_id"))
		require.Equal(t, loginSecret, form.Get("client_secret"))
		require.Equal(t, login.scheme == "GitHub", form.Get("code_verifier") != "")
		delete(h.tickets.last, wicket.ExternalCookieAuthenticationScheme)
	}
	require.EqualValues(t, 4, shared.used.Load())
	require.Zero(t, shared.closed.Load())
	require.NotContains(t, h.logs.String(), loginSecret)
	require.NotContains(t, h.logs.String(), loginToken)

	// Every login has a browser of its own: one browser gives up the oldest of
	// too many unfinished logins.
	const rounds = 10
	var wait sync.WaitGroup
	failures := make(chan error, rounds*len(logins))
	for range rounds {
		for _, login := range logins {
			wait.Go(func() { failures <- h.loginAlone(login.scheme, login.callback) })
		}
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		require.NoError(t, err)
	}
	require.Len(t, provider.forms, (rounds+1)*len(logins))
	require.EqualValues(t, 4+4*rounds, shared.used.Load())

	require.NoError(t, h.root.Close())
	require.Zero(t, shared.closed.Load())
}

func TestFreezeRefusesUnusableExternalLogins(t *testing.T) {
	t.Parallel()
	const hidden = "secret-in-a-value"
	good := func(change func(*google.Options)) func(*di.Root) {
		return func(root *di.Root) {
			root.ServerConfig().AddGoogleLogin(wicket.GoogleAuthenticationScheme, func(o *google.Options) {
				o.SetClientId("id")
				o.SetClientSecret(hidden)
				change(o)
			})
		}
	}
	oauthLogin := func(change func(*oauthcore.Options)) func(*di.Root) {
		return func(root *di.Root) {
			root.ServerConfig().AddOAuthLogin("GitHub", func(o *oauthcore.Options) {
				o.SetClientId("id")
				o.SetClientSecret(hidden)
				o.SetCallbackPath("/signin-github")
				o.SetAuthorizationEndpoint("https://provider.example/authorize")
				o.SetTokenEndpoint("https://provider.example/token")
				change(o)
			})
		}
	}
	schemes := func(root *di.Root) *authcore.SchemeProvider { return godi.GetRequired[*authcore.SchemeProvider](root) }
	tests := map[string]struct {
		configure func(*di.Root)
		want      string
	}{
		"no id":     {good(func(o *google.Options) { o.SetClientId("") }), "ClientId must be provided"},
		"no secret": {good(func(o *google.Options) { o.SetClientSecret(" ") }), "ClientSecret must be provided"},
		"facebook without credentials": {func(r *di.Root) {
			r.ServerConfig().AddFacebookLogin("Facebook", func(*facebook.Options) {})
		}, "AppId must be provided"},
		"facebook under another name": {func(r *di.Root) {
			r.ServerConfig().AddFacebookLogin("Facebook-Two", func(o *facebook.Options) { o.SetAppId("id") })
		}, "AppSecret must be provided"},
		"facebook http endpoint": {func(r *di.Root) {
			r.ServerConfig().AddFacebookLogin("Facebook", func(o *facebook.Options) {
				o.SetAppId("id")
				o.SetAppSecret(hidden)
				o.SetTokenEndpoint("http://provider.example/token?key=" + hidden)
			})
		}, "TokenEndpoint must be an absolute https address"},
		"oauth without callback": {func(r *di.Root) {
			r.ServerConfig().AddOAuthLogin("GitHub", func(o *oauthcore.Options) { o.SetClientId("id") })
		}, "CallbackPath option must be provided"},
		"signs in to another login": {func(r *di.Root) {
			good(func(o *google.Options) { o.SetSignInScheme("Google-Two") })(r)
			r.ServerConfig().AddGoogleLogin("Google-Two", func(o *google.Options) {
				o.SetClientId("id")
				o.SetClientSecret("s")
				o.SetCallbackPath("/two")
			})
		}, `the SignInScheme "Google-Two" is an external login`},
		"signs in to the built-in handler":  {good(func(o *google.Options) { o.SetSignInScheme("Facebook") }), `the SignInScheme "Facebook" is an external login`},
		"token endpoint":                    {good(func(o *google.Options) { o.SetCallbackPath("/connect/token") }), "is the path of an endpoint of the server"},
		"discovery, other case":             {good(func(o *google.Options) { o.SetCallbackPath("/.Well-Known/openid-configuration") }), "is the path of an endpoint of the server"},
		"registration endpoint":             {good(func(o *google.Options) { o.SetCallbackPath("/connect/register") }), "is the path of an endpoint of the server"},
		"metadata of an issuer with a path": {good(func(o *google.Options) { o.SetCallbackPath("/.well-known/oauth-authorization-server/tenant") }), "is the path of an endpoint of the server"},
		"start page":                        {good(func(o *google.Options) { o.SetCallbackPath("/") }), `must not be "/"`},
		"oauth without events":              {oauthLogin(func(o *oauthcore.Options) { o.SetEvents(nil) }), "OnCreatingTicket must be set"},
		"oauth without OnCreatingTicket": {oauthLogin(func(o *oauthcore.Options) {
			events := oauthcore.NewEvents[*oauthcore.Options]()
			events.OnCreatingTicket = nil
			o.SetEvents(events)
		}), "OnCreatingTicket must be set"},
		"two sources": {func(r *di.Root) {
			good(func(*google.Options) {})(r)
			r.ServerConfig().SetAuthenticationHandlerProvider("Google", func(godi.Provider) auth.Handler { return nil })
		}, "use one of them"},
		"registered without callback": {func(r *di.Root) {
			good(func(*google.Options) {})(r)
			_ = schemes(r).AddScheme(auth.NewScheme("Google", "google"))
		}, "would not receive its callback"},
		"same callback": {func(r *di.Root) {
			good(func(*google.Options) {})(r)
			r.ServerConfig().AddGoogleLogin("Other", func(o *google.Options) { o.SetClientId("id"); o.SetClientSecret("s") })
		}, "have the same CallbackPath"},
		"state format": {good(func(o *google.Options) {
			o.SetStateDataFormat(authcore.NewPropertiesDataFormat(nil))
		}), "StateDataFormat must not be set"},
		"time limit":          {good(func(o *google.Options) { o.SetRemoteAuthenticationTimeout(0) }), "RemoteAuthenticationTimeout must be positive"},
		"backchannel timeout": {good(func(o *google.Options) { o.SetBackchannelTimeout(0) }), "BackchannelTimeout must be positive"},
		"sign in to itself":   {good(func(o *google.Options) { o.SetSignInScheme("Google") }), "SignInScheme must name another scheme"},
		"http endpoint":       {good(func(o *google.Options) { o.SetTokenEndpoint("http://provider.example/token?key=" + hidden) }), "TokenEndpoint must be an absolute https address"},
		"malformed endpoint":  {good(func(o *google.Options) { o.SetAuthorizationEndpoint("https://a b/" + hidden) }), "AuthorizationEndpoint must be"},
		"user in an endpoint": {good(func(o *google.Options) {
			o.SetTokenEndpoint("https://user:" + hidden + "@provider.example/token")
		}), "TokenEndpoint must be an absolute https address"},
		"metadata of an issuer, other case": {good(func(o *google.Options) { o.SetCallbackPath("/.Well-Known/OAuth-Authorization-Server/tenant") }), "is the path of an endpoint of the server"},
		"no user endpoint":                  {good(func(o *google.Options) { o.SetUserInformationEndpoint("") }), "UserInformationEndpoint must be"},
		"foreign events":                    {good(func(o *google.Options) { o.SetEvents(oauthcore.NewEvents[*facebook.Options]()) }), "SetEvents was called with a value of type"},
		"cookie policy":                     {good(func(o *google.Options) { o.CorrelationCookie().SetSecurePolicy(cookiespkg.CookieSecurePolicyNone) }), "must not be CookieSecurePolicyNone"},
		"cookie path":                       {good(func(o *google.Options) { o.CorrelationCookie().SetPath("/signin-google") }), "must not have a Path"},
		"cookie name":                       {good(func(o *google.Options) { o.CorrelationCookie().SetName("a b") }), "the name of CorrelationCookie"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newLoginHost(t, test.configure)
			text := func() (text string) {
				defer func() { text = fmt.Sprint(recover()) }()
				h.root.ServerConfig().Freeze()
				return
			}()
			require.Contains(t, text, test.want)
			require.NotContains(t, text, hidden)
			require.NotContains(t, h.logs.String(), hidden)
			t.Log(text)
		})
	}
}

func TestAddExternalLoginRefusesNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", " Google", "wicket", "wicket.external", "Bearer", "local", "x\ny", "\xff"} {
		h := newLoginHost(t, nil)
		text := func() (text string) {
			defer func() { text = fmt.Sprint(recover()) }()
			h.root.ServerConfig().AddGoogleLogin(name, func(*google.Options) {})
			return
		}()
		require.Contains(t, text, fmt.Sprintf("AddGoogleLogin: the scheme name %q ", name))
	}
	h := newLoginHost(t, nil)
	require.PanicsWithValue(t, `AddOAuthLogin: the scheme name "Google" belongs to another provider`, func() {
		h.root.ServerConfig().AddOAuthLogin("Google", func(*oauthcore.Options) {})
	})
	require.PanicsWithValue(t, `AddGoogleLogin: the scheme name "Facebook" belongs to another provider`, func() {
		h.root.ServerConfig().AddGoogleLogin("Facebook", func(*google.Options) {})
	})
	require.PanicsWithValue(t, `AddOAuthLogin: configure of scheme "GitHub" is nil`, func() {
		h.root.ServerConfig().AddOAuthLogin("GitHub", nil)
	})
	h.root.ServerConfig().AddGoogleLogin("Google", func(*google.Options) {})
	require.PanicsWithValue(t, `AddGoogleLogin: a login with the scheme name "Google" was added before`, func() {
		h.root.ServerConfig().AddGoogleLogin("Google", func(*google.Options) {})
	})
	h.root.ServerConfig().AddGoogleLogin("Shared", func(*google.Options) {})
	require.PanicsWithValue(t, `AddOAuthLogin: a login with the scheme name "Shared" was added before`, func() {
		h.root.ServerConfig().AddOAuthLogin("Shared", func(*oauthcore.Options) {})
	})
}

// TestValidatorsOfTheHandlersKeepTheirCheck asks the container for one validator
// of the options, as a host may do for a handler of its own.
func TestValidatorsOfTheHandlersKeepTheirCheck(t *testing.T) {
	t.Parallel()
	h := newLoginHost(t, nil)
	g, fb := godi.GetRequired[optspkg.ValidateOptions[*google.Options]](h.root), godi.GetRequired[optspkg.ValidateOptions[*facebook.Options]](h.root)
	require.ErrorIs(t, g.Validate(wicket.GoogleAuthenticationScheme, google.NewOptions()), wicket.ArgumentNullException)
	require.ErrorIs(t, fb.Validate(wicket.FacebookAuthenticationScheme, facebook.NewOptions()), wicket.ArgumentNullException)
	require.NoError(t, g.Validate("Other", google.NewOptions()))
	require.NoError(t, fb.Validate("Other", facebook.NewOptions()))

	// The container has these methods only while each validator is registered once.
	require.Equal(t, g, h.root.ValidateOptions__google_Options())
	require.Equal(t, fb, h.root.ValidateOptions__facebook_Options())
}

type builtGoogleOptions struct{ build func() *google.Options }

func (m builtGoogleOptions) CurrentValue() (*google.Options, error) { return m.build(), nil }
func (m builtGoogleOptions) Get(string) (*google.Options, error)    { return m.build(), nil }

// TestHandlerOfTheHostKeepsWorking uses the way to a Google login that needs no
// AddGoogleLogin.
func TestHandlerOfTheHostKeepsWorking(t *testing.T) {
	t.Parallel()
	provider := newLoginProvider(t)
	h := newLoginHost(t, func(root *di.Root) {
		cfg := root.ServerConfig()
		require.NoError(t, godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(auth.NewRequestHandlerScheme("Google", "google")))
		post := oauthcore.NewPostConfigureOptions[*google.Options](godi.GetRequired[dp.DataProtectionProvider](root))
		cfg.SetAuthenticationHandlerProvider("Google", func(p godi.Provider) auth.Handler {
			return google.NewHandler(builtGoogleOptions{func() *google.Options {
				o := google.NewOptions()
				atProvider(provider, o, "by-hand")
				o.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
				_ = post.PostConfigure("Google", o)
				return o
			}}, godi.GetRequired[*slog.Logger](p), godi.GetRequired[services.SystemClock](p))
		})
	})
	h.serve(t)
	started, finished, body := h.login(t, "Google", "/signin-google")
	require.Equal(t, "/done", finished.Header.Get("Location"), "%s", body)
	require.True(t, strings.HasPrefix(started.Cookies()[0].Name, ".wicket.Correlation."))
	require.NotContains(t, h.logs.String(), "registered without credentials")
}

func TestExternalLoginDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	elsewhere := newLoginProvider(t)
	h := newLoginHost(t, func(root *di.Root) {
		root.ServerConfig().AddGoogleLogin("Google", func(o *google.Options) {
			atProvider(elsewhere, o, "id")
			o.SetTokenEndpoint(elsewhere.URL + "/moved")
			o.SetBackchannel(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }})
		})
	})
	elsewhere.Config.Handler.(*http.ServeMux).HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/token", http.StatusTemporaryRedirect)
	})
	h.serve(t)
	_, finished, _ := h.login(t, "Google", "/signin-google")
	require.Equal(t, 500, finished.StatusCode)
	require.Empty(t, elsewhere.forms)
	require.NotContains(t, h.logs.String(), loginSecret)
}

// TestFreezeWarnsAboutUnusableSignInScheme names schemes no user can be signed
// in to.
func TestFreezeWarnsAboutUnusableSignInScheme(t *testing.T) {
	t.Parallel()
	const missing, unknown, unset = "is not registered", "has a name no handler can be set for", "has no handler"
	handler := func(root *di.Root, scheme string) {
		root.ServerConfig().SetAuthenticationHandlerProvider(scheme, func(godi.Provider) auth.Handler { return &loginTicketHandler{} })
	}
	register := func(root *di.Root, scheme string) {
		_ = godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(auth.NewScheme(scheme, "ticket"))
	}
	tests := map[string]struct {
		signIn  string
		prepare func(*di.Root)
		want    string
	}{
		"external cookie":        {wicket.ExternalCookieAuthenticationScheme, nil, ""},
		"default cookie":         {wicket.DefaultCookieAuthenticationScheme, nil, ""},
		"facebook of the host":   {"Facebook", func(r *di.Root) { handler(r, "Facebook"); register(r, "Facebook") }, ""},
		"not registered":         {"my.cookie", nil, missing},
		"custom name":            {"my.cookie", func(r *di.Root) { handler(r, "my.cookie"); register(r, "my.cookie") }, unknown},
		"local":                  {"local", func(r *di.Root) { register(r, "local") }, unknown},
		"bearer without handler": {"Bearer", func(r *di.Root) { register(r, "Bearer") }, unset},
		"cookie without handler": {wicket.ExternalCookieAuthenticationScheme, func(r *di.Root) {
			r.ServerConfig().SetAuthenticationHandlerProvider(wicket.ExternalCookieAuthenticationScheme, nil)
		}, unset},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newLoginHost(t, func(root *di.Root) {
				root.ServerConfig().AddGoogleLogin("Google", func(o *google.Options) {
					o.SetClientId("id")
					o.SetClientSecret("s")
					o.SetSignInScheme(test.signIn)
				})
				if test.prepare != nil {
					test.prepare(root)
				}
			})
			h.root.ServerConfig().Freeze()
			for _, warning := range []string{missing, unknown, unset} {
				require.Equal(t, warning == test.want, strings.Contains(h.logs.String(), "the SignInScheme of an external login "+warning), warning)
			}
		})
	}
}

// TestExternalLoginOptionsHideTheSecret prints options and what holds them.
func TestExternalLoginOptionsHideTheSecret(t *testing.T) {
	t.Parallel()
	h := newLoginHost(t, func(root *di.Root) {
		root.ServerConfig().AddGoogleLogin("Google", func(o *google.Options) { o.SetClientId("id"); o.SetClientSecret(loginSecret) })
	})
	h.root.ServerConfig().Freeze()
	fb := facebook.NewOptions()
	fb.SetAppSecret(loginSecret)
	g, err := godi.GetRequired[optspkg.OptionsMonitor[*google.Options]](h.root).Get("Google")
	require.NoError(t, err)
	for _, value := range []any{g, *g, g.Options, *g.Options, fb, *fb, []any{g}, h.root.ServerConfig(), struct{ O *oauthcore.Options }{g.Options}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			require.NotContains(t, fmt.Sprintf(verb, value), loginSecret, "%s %T", verb, value)
			require.NotContains(t, fmt.Sprintf(verb, value), fmt.Sprintf("%x", loginSecret), "%s %T", verb, value)
		}
		for _, handler := range []slog.Handler{slog.NewTextHandler(h.logs, nil), slog.NewJSONHandler(h.logs, nil)} {
			slog.New(handler).Info("options", "value", value)
		}
	}
	require.NotContains(t, h.logs.String(), loginSecret)
	encoded, err := json.Marshal(g)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), loginSecret)
	t.Log(fmt.Sprintf("%+v", g), string(encoded))
	var none *oauthcore.Options
	_ = fmt.Sprintf("%v", none)
	slog.New(slog.NewTextHandler(h.logs, nil)).Info("x", "v", none)
}

type oauthTicket = oauthcore.CreatingTicketContext[*oauthcore.Options]

// TestOAuthLoginNeedsAUserIdentifier checks that nobody is signed in unless
// OnCreatingTicket tells who the user is.
func TestOAuthLoginNeedsAUserIdentifier(t *testing.T) {
	t.Parallel()
	add := func(claimType string, value any) func(*oauthTicket) error {
		return func(ctx *oauthTicket) error {
			ctx.Identity().AddClaim(claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value)))
			return nil
		}
	}
	tests := map[string]struct {
		create   func(*oauthTicket) error
		accepted bool
	}{
		"default event": {create: nil},
		"name only":     {create: add(claims.Name, "Provider User")},
		"blank":         {create: add(claims.NameIdentifier, " ")},
		"number":        {create: add(claims.NameIdentifier, 42)},
		"no principal":  {create: func(ctx *oauthTicket) error { ctx.Principal = nil; return nil }},
		"number in JSON": {create: func(ctx *oauthTicket) error {
			oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "id").Run(`{"id":42}`, ctx.Identity(), "GitHub")
			return nil
		}},
		"name identifier": {create: add(claims.NameIdentifier, "42"), accepted: true},
		"sub":             {create: add(wicket.JwtClaimTypesSubject, "42"), accepted: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			received, p := false, newLoginProvider(t)
			h := newLoginHost(t, func(root *di.Root) {
				root.ServerConfig().AddOAuthLogin("GitHub", func(o *oauthcore.Options) {
					atProvider(p, o, "id")
					o.SetCallbackPath("/signin-github")
					events := oauthcore.NewEvents[*oauthcore.Options]()
					if test.create != nil {
						events.OnCreatingTicket = test.create
					}
					events.OnTicketReceived = func(*authevents.TicketReceivedContext[*oauthcore.Options]) error {
						received = true
						return nil
					}
					o.SetEvents(events)
				})
			})
			h.serve(t)
			_, finished, body := h.login(t, "GitHub", "/signin-github")
			require.Equal(t, test.accepted, received)
			require.Equal(t, test.accepted, len(h.tickets.last) == 1)
			if test.accepted {
				require.Equal(t, "/done", finished.Header.Get("Location"), body)
				return
			}
			require.Equal(t, 500, finished.StatusCode)
			require.Contains(t, h.logs.String(), "the login has no user identifier")
		})
	}
}

// TestFreezeWarnsAboutSchemesWithoutCredentials registers the schemes without
// adding their logins. The server starts and serves other pages.
func TestFreezeWarnsAboutSchemesWithoutCredentials(t *testing.T) {
	t.Parallel()
	const warning = "registered without credentials"
	h := newLoginHost(t, func(root *di.Root) {
		schemes := godi.GetRequired[*authcore.SchemeProvider](root)
		require.NoError(t, schemes.AddScheme(auth.NewRequestHandlerScheme("Google", "google")))
		require.NoError(t, schemes.AddScheme(auth.NewScheme("Facebook", "facebook")))
	})
	h.serve(t)
	require.Equal(t, 2, strings.Count(h.logs.String(), warning))
	require.Contains(t, h.logs.String(), "scheme=Google method=AddGoogleLogin")
	require.Contains(t, h.logs.String(), "scheme=Facebook method=AddFacebookLogin")
	response, _ := h.get(t, "/.well-known/openid-configuration")
	require.Equal(t, 200, response.StatusCode)
	started, _, _ := h.login(t, "Google", "/signin-google")
	require.Equal(t, 500, started.StatusCode)

	h = newLoginHost(t, nil)
	h.serve(t)
	require.NotContains(t, h.logs.String(), warning)
}

func TestFreezeWarnsAboutCookiesThatNeedHttps(t *testing.T) {
	t.Parallel()
	const prefix, sameSite = "__Host- prefix that is not Secure", "SameSite=None that is not Secure"
	tests := map[string]struct {
		change func(cookiespkg.Builder)
		want   []string
	}{
		"default":     {func(cookiespkg.Builder) {}, nil},
		"name only":   {func(b cookiespkg.Builder) { b.SetName(authcore.CorrelationPrefix) }, nil},
		"policy only": {func(b cookiespkg.Builder) { b.SetSecurePolicy(cookiespkg.CookieSecurePolicySameAsRequest) }, []string{prefix, sameSite}},
		"name and policy": {func(b cookiespkg.Builder) {
			b.SetName(authcore.CorrelationPrefix)
			b.SetSecurePolicy(cookiespkg.CookieSecurePolicySameAsRequest)
		}, []string{sameSite}},
		"plain http": {plainHttp, nil},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newLoginHost(t, func(root *di.Root) {
				root.ServerConfig().AddGoogleLogin("Google", func(o *google.Options) {
					o.SetClientId("id")
					o.SetClientSecret("s")
					test.change(o.CorrelationCookie())
				})
			})
			h.root.ServerConfig().Freeze()
			for _, warning := range []string{prefix, sameSite} {
				require.Equal(t, slices.Contains(test.want, warning), strings.Contains(h.logs.String(), warning), warning)
			}
		})
	}
}

func plainHttp(b cookiespkg.Builder) {
	b.SetName(authcore.CorrelationPrefix)
	b.SetSecurePolicy(cookiespkg.CookieSecurePolicySameAsRequest)
	b.SetSameSite(http.SameSiteLaxMode)
}

// TestStateOfAnotherLoginIsRefused brings the state of one login to the
// callback of another.
func TestStateOfAnotherLoginIsRefused(t *testing.T) {
	t.Parallel()
	p := newLoginProvider(t)
	h := newLoginHost(t, func(root *di.Root) {
		for name, path := range map[string]string{"One": "/one", "Two": "/two"} {
			root.ServerConfig().AddGoogleLogin(name, func(o *google.Options) {
				atProvider(p, o, name)
				o.SetCallbackPath(path)
			})
		}
	})
	h.serve(t)
	_, finished, _ := h.login(t, "One", "/two")
	require.Equal(t, 500, finished.StatusCode)
	require.Empty(t, p.forms)
	require.Empty(t, h.tickets.last)
}

func TestExternalLoginWithDataProtection(t *testing.T) {
	t.Parallel()
	p := newLoginProvider(t)
	h := newLoginHost(t, func(root *di.Root) {
		root.ServerConfig().EnableDataProtection()
		root.ServerConfig().SetDataProtectionKey(make([]byte, 64))
		root.ServerConfig().AddGoogleLogin("Google", func(o *google.Options) { atProvider(p, o, "id") })
	})
	h.serve(t)
	_, finished, body := h.login(t, "Google", "/signin-google")
	require.Equal(t, "/done", finished.Header.Get("Location"), body)
}

type builtOAuthOptions struct {
	build func() (*oauthcore.Options, error)
}

func (m builtOAuthOptions) CurrentValue() (*oauthcore.Options, error) { return m.build() }
func (m builtOAuthOptions) Get(string) (*oauthcore.Options, error)    { return m.build() }

// countingProtection counts the protectors it makes.
type countingProtection struct {
	dp.DataProtectionProvider
	made atomic.Int32
}

func (c *countingProtection) Create(purpose string) dp.DataProtector {
	c.made.Add(1)
	return c.DataProtectionProvider.Create(purpose)
}

// TestOAuthOptionsOfTheHostAreLeftAlone takes the options of a handler of the
// host from the container. Only those of AddOAuthLogin are filled in.
func TestOAuthOptionsOfTheHostAreLeftAlone(t *testing.T) {
	t.Parallel()
	p, shared := newLoginProvider(t), &sharedTransport{}
	var protection *countingProtection
	h := newLoginHost(t, func(root *di.Root) {
		protection = &countingProtection{DataProtectionProvider: godi.GetRequired[dp.DataProtectionProvider](root)}
		post := oauthcore.NewPostConfigureOptions[*oauthcore.Options](godi.GetRequired[dp.DataProtectionProvider](root))
		root.ServerConfig().AddOAuthLogin("Added", func(o *oauthcore.Options) {
			atProvider(p, o, "added")
			o.SetCallbackPath("/added")
			events := oauthcore.NewEvents[*oauthcore.Options]()
			events.OnCreatingTicket = createUser
			o.SetEvents(events)
		})
		require.NoError(t, godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(auth.NewRequestHandlerScheme("Google", "oauth")))
		root.ServerConfig().SetAuthenticationHandlerProvider("Google", func(scope godi.Provider) auth.Handler {
			handler := oauthcore.NewHandler(builtOAuthOptions{func() (*oauthcore.Options, error) {
				o, err := godi.GetRequired[optspkg.OptionsMonitor[*oauthcore.Options]](scope).Get("Google")
				if err != nil {
					return nil, err
				}
				atProvider(p, o, "own")
				o.SetCallbackPath("/own")
				o.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
				o.SetBackchannelHttpHandler(shared)
				o.SetDataProtectionProvider(protection)
				return o, post.PostConfigure("Google", o)
			}}, godi.GetRequired[*slog.Logger](scope), godi.GetRequired[services.SystemClock](scope))
			handler.Override(handler)
			return handler
		})
	})
	h.serve(t)
	monitor := godi.GetRequired[optspkg.OptionsMonitor[*oauthcore.Options]](h.root)
	for name, filled := range map[string]bool{"": false, "Google": false, "Other": false, "Added": true} {
		o, err := monitor.Get(name)
		require.NoError(t, err)
		require.Equal(t, filled, o.StateDataFormat() != nil, name)
		require.Equal(t, filled, o.Backchannel() != nil, name)
		require.Equal(t, filled, o.DataProtectionProvider() != nil, name)
		require.Equal(t, filled, o.UsePkce(), name)
	}

	_, finished, body := h.login(t, "Google", "/own")
	require.Equal(t, "/done", finished.Header.Get("Location"), body)
	require.EqualValues(t, 1, shared.used.Load())
	require.Positive(t, protection.made.Load())
}

// TestOAuthHandlerOfTheHostMayLeaveOutTheIdentifier signs in with a handler the
// host built, which adds no claim. Only logins of AddOAuthLogin need one.
func TestOAuthHandlerOfTheHostMayLeaveOutTheIdentifier(t *testing.T) {
	t.Parallel()
	p := newLoginProvider(t)
	h := newLoginHost(t, func(root *di.Root) {
		post := oauthcore.NewPostConfigureOptions[*oauthcore.Options](godi.GetRequired[dp.DataProtectionProvider](root))
		require.NoError(t, godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(auth.NewRequestHandlerScheme("Google", "oauth")))
		root.ServerConfig().SetAuthenticationHandlerProvider("Google", func(scope godi.Provider) auth.Handler {
			handler := oauthcore.NewHandler(builtOAuthOptions{func() (*oauthcore.Options, error) {
				o := oauthcore.NewOptions()
				atProvider(p, o, "own")
				o.SetCallbackPath("/own")
				o.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
				return o, post.PostConfigure("Google", o)
			}}, godi.GetRequired[*slog.Logger](scope), godi.GetRequired[services.SystemClock](scope))
			handler.Override(handler)
			return handler
		})
	})
	h.serve(t)
	_, finished, body := h.login(t, "Google", "/own")
	require.Equal(t, "/done", finished.Header.Get("Location"), body)
	user := h.tickets.last[wicket.ExternalCookieAuthenticationScheme]
	require.NotNil(t, user)
	require.Nil(t, user.FindFirst(claims.NameIdentifier))
	require.Nil(t, user.FindFirst(wicket.JwtClaimTypesSubject))
}
