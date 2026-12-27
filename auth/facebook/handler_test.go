// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package facebook_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	claimspkg "github.com/gonewx/wicket/claims"
	svcimpl "github.com/gonewx/wicket/services/impl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type staticOptionsMonitor struct {
	opts *facebook.Options
}

func (m *staticOptionsMonitor) CurrentValue() (*facebook.Options, error) {
	return m.opts, nil
}

func (m *staticOptionsMonitor) Get(_ string) (*facebook.Options, error) {
	return m.opts, nil
}

func newTestOptions(configure func(*facebook.Options)) *facebook.Options {
	opts := facebook.NewOptions()
	opts.SetAppId("test-app-id")
	opts.SetAppSecret("test-app-secret")

	dpProvider := svcimpl.NewDataProtectionProvider()
	pc := oauthcore.NewPostConfigureOptions[*facebook.Options](dpProvider)
	// A state format that needs no login to be started.
	opts.SetStateDataFormat(authcore.NewPropertiesDataFormat(dpProvider.Create("state")))
	if configure != nil {
		configure(opts)
	}
	_ = pc.PostConfigure("Facebook", opts)
	return opts
}

func newTestHandler(opts *facebook.Options) *facebook.Handler {
	mon := &staticOptionsMonitor{opts: opts}
	logger := slog.Default()
	clock := svcimpl.SystemClock{}
	return facebook.NewHandler(mon, logger, clock)
}

func initHandler(t *testing.T, h *facebook.Handler) (*http.Request, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://testhost/challenge", nil)
	w := httptest.NewRecorder()
	scheme := &auth.Scheme{Name: "Facebook", HandlerType: "FacebookHandler"}
	err := h.Initialize(req, w, scheme)
	require.NoError(t, err)
	return req, w
}

func TestFacebookOptionsDefaults(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		check func(*testing.T, *facebook.Options)
	}{
		"callback path is /signin-facebook": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Equal(t, "/signin-facebook", o.CallbackPath())
			},
		},
		"authorization endpoint is Facebook dialog": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Equal(t, "https://www.facebook.com/v11.0/dialog/oauth", o.AuthorizationEndpoint())
			},
		},
		"token endpoint is Facebook graph": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Equal(t, "https://graph.facebook.com/v11.0/oauth/access_token", o.TokenEndpoint())
			},
		},
		"userinfo endpoint is Facebook graph me": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Equal(t, "https://graph.facebook.com/v11.0/me", o.UserInformationEndpoint())
			},
		},
		"default scope is email only": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Equal(t, []string{"email"}, o.Scope())
			},
		},
		"appsecret_proof enabled by default": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.True(t, o.SendAppSecretProof)
			},
		},
		"has fourteen claim actions": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Len(t, o.ClaimActions(), 14)
			},
		},
		"default fields are name email first_name last_name": {
			check: func(t *testing.T, o *facebook.Options) {
				assert.Equal(t, []string{"name", "email", "first_name", "last_name"}, o.Fields())
			},
		},
		"New factory creates valid instance": {
			check: func(t *testing.T, o *facebook.Options) {
				fresh := o.New()
				require.NotNil(t, fresh)
				assert.Equal(t, "/signin-facebook", fresh.CallbackPath())
				assert.True(t, fresh.SendAppSecretProof)
			},
		},
		"authentication scheme constant matches": {
			check: func(t *testing.T, _ *facebook.Options) {
				assert.Equal(t, "Facebook", facebook.AuthenticationScheme)
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := facebook.NewOptions()
			tc.check(t, opts)
		})
	}
}

func TestFacebookDefaultConstants(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		got  string
		want string
	}{
		"display name": {
			got: facebook.DisplayName, want: "Facebook",
		},
		"authorization endpoint": {
			got: facebook.AuthorizationEndpoint, want: "https://www.facebook.com/v11.0/dialog/oauth",
		},
		"token endpoint": {
			got: facebook.TokenEndpoint, want: "https://graph.facebook.com/v11.0/oauth/access_token",
		},
		"userinfo endpoint": {
			got: facebook.UserInformationEndpoint, want: "https://graph.facebook.com/v11.0/me",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, tc.got)
		})
	}
}

func TestFacebookOptionsValidate(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		configure       func(*facebook.Options)
		wantErr         bool
		wantErrContains string
	}{
		"missing AppId fails with named argument error": {
			configure: func(o *facebook.Options) {
				o.SetAppSecret("secret-only")
			},
			wantErr:         true,
			wantErrContains: "AppId",
		},
		"blank AppId fails with named argument error": {
			configure: func(o *facebook.Options) {
				o.SetAppId("   ")
				o.SetAppSecret("secret-only")
			},
			wantErr:         true,
			wantErrContains: "AppId",
		},
		"missing AppSecret fails with named argument error": {
			configure: func(o *facebook.Options) {
				o.SetAppId("id-only")
			},
			wantErr:         true,
			wantErrContains: "AppSecret",
		},
		"both provided passes validation": {
			configure: func(o *facebook.Options) {
				o.SetAppId("id")
				o.SetAppSecret("secret")
			},
			wantErr: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := facebook.NewOptions()
			tc.configure(opts)
			err := opts.Validate()
			if tc.wantErr {
				require.Error(t, err)
				assert.ErrorIs(t, err, wicket.ArgumentNullException)
				assert.Contains(t, err.Error(), tc.wantErrContains)
				assert.NotContains(t, err.Error(), "Exception_")
				assert.True(t, strings.HasPrefix(err.Error(), "facebook: "), "error %q must carry the facebook: prefix", err.Error())
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestFacebookOptionsValidateDelegatesCoreMessage observes the oauth core-layer
// message through the facebook Validate delegation (DW-388).
func TestFacebookOptionsValidateDelegatesCoreMessage(t *testing.T) {
	t.Parallel()

	opts := facebook.NewOptions()
	opts.SetAppId("id")
	opts.SetAppSecret("secret")
	opts.SetTokenEndpoint("")

	err := opts.Validate()
	require.Error(t, err)
	assert.ErrorIs(t, err, wicket.ArgumentNullException)
	assert.True(t, strings.HasPrefix(err.Error(), "oauth: TokenEndpoint must be provided: "), "unexpected error %q", err.Error())
	assert.NotContains(t, err.Error(), "Exception_")
}

// TestFacebookOptionsValidateBlankCallbackPath observes, through the facebook
// Validate delegation, that an empty and a whitespace-only CallbackPath yield the
// same auth/core RemoteOptions message (DW-488).
func TestFacebookOptionsValidateBlankCallbackPath(t *testing.T) {
	t.Parallel()

	validate := func(callbackPath string) error {
		opts := facebook.NewOptions()
		opts.SetAppId("id")
		opts.SetAppSecret("secret")
		opts.SetCallbackPath(callbackPath)
		return opts.Validate()
	}

	emptyErr := validate("")
	blankErr := validate("   ")
	for _, err := range []error{emptyErr, blankErr} {
		require.Error(t, err)
		assert.ErrorIs(t, err, wicket.ArgumentNullException)
		assert.True(t, strings.HasPrefix(err.Error(), "The CallbackPath option must be provided. "), "unexpected error %q", err.Error())
		assert.False(t, strings.HasPrefix(err.Error(), "oauth: "), "unexpected oauth: prefix in %q", err.Error())
	}
	assert.Equal(t, emptyErr.Error(), blankErr.Error())
}

// TestFacebookOptionsValidateDefaultCallbackPath checks that the default
// CallbackPath satisfies the auth/core shape rules (DW-528).
func TestFacebookOptionsValidateDefaultCallbackPath(t *testing.T) {
	t.Parallel()

	opts := facebook.NewOptions()
	opts.SetAppId("id")
	opts.SetAppSecret("secret")
	require.NoError(t, opts.Validate())
}

func TestFacebookAppIdAliasing(t *testing.T) {
	t.Parallel()

	opts := facebook.NewOptions()
	opts.SetAppId("alias-app-id")
	opts.SetAppSecret("alias-app-secret")

	assert.Equal(t, "alias-app-id", opts.ClientId())
	assert.Equal(t, "alias-app-secret", opts.ClientSecret())

	opts.SetClientId("direct-client-id")
	opts.SetClientSecret("direct-client-secret")

	assert.Equal(t, "direct-client-id", opts.AppId())
	assert.Equal(t, "direct-client-secret", opts.AppSecret())
}

func TestFacebookAddFields(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		add  []string
		want []string
	}{
		"duplicate field is not appended": {
			add:  []string{"email"},
			want: []string{"name", "email", "first_name", "last_name"},
		},
		"new field is appended": {
			add:  []string{"birthday"},
			want: []string{"name", "email", "first_name", "last_name", "birthday"},
		},
		"mixed new and duplicate fields": {
			add:  []string{"name", "picture", "picture", "locale"},
			want: []string{"name", "email", "first_name", "last_name", "picture", "locale"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := facebook.NewOptions()
			opts.AddFields(tc.add...)
			assert.Equal(t, tc.want, opts.Fields())
		})
	}
}

func TestFacebookBuildChallengeUrl(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		configure    func(*facebook.Options)
		properties   func() *auth.Properties
		checkUrl     func(*testing.T, *url.URL)
		checkPresent map[string]string
		checkAbsent  []string
	}{
		"redirects to Facebook authorization endpoint": {
			properties: func() *auth.Properties { return auth.NewProperties() },
			checkUrl: func(t *testing.T, u *url.URL) {
				assert.Equal(t, "https", u.Scheme)
				assert.Equal(t, "www.facebook.com", u.Host)
				assert.Equal(t, "/v11.0/dialog/oauth", u.Path)
			},
		},
		"includes required parameters": {
			properties: func() *auth.Properties { return auth.NewProperties() },
			checkPresent: map[string]string{
				"response_type": "code",
				"client_id":     "test-app-id",
				"redirect_uri":  "http://testhost/signin-facebook",
			},
			checkUrl: func(t *testing.T, u *url.URL) {
				assert.NotEmpty(t, u.Query().Get("scope"))
				assert.NotEmpty(t, u.Query().Get("state"))
			},
		},
		"default scope is email": {
			properties: func() *auth.Properties { return auth.NewProperties() },
			checkPresent: map[string]string{
				"scope": "email",
			},
		},
		"configured scopes are comma joined": {
			configure: func(o *facebook.Options) {
				o.ClearScope()
				o.AddScope("foo")
				o.AddScope("bar")
			},
			properties: func() *auth.Properties { return auth.NewProperties() },
			checkPresent: map[string]string{
				"scope": "foo,bar",
			},
		},
		"challenge properties scope overrides configured scope": {
			configure: func(o *facebook.Options) {
				o.ClearScope()
				o.AddScope("foo")
				o.AddScope("bar")
			},
			properties: func() *auth.Properties {
				cp := oauth.NewChallengeProperties()
				cp.SetScope([]string{"baz", "qux"})
				return cp.Properties
			},
			checkPresent: map[string]string{
				"scope": "baz,qux",
			},
		},
		"scope parameter on plain properties overrides configured scope": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(oauth.ScopeKey, []string{"baz", "qux"})
				return p
			},
			checkPresent: map[string]string{
				"scope": "baz,qux",
			},
		},
		"pkce disabled by default": {
			properties:  func() *auth.Properties { return auth.NewProperties() },
			checkAbsent: []string{"code_challenge", "code_challenge_method"},
		},
		"pkce enabled flows through base challenge path": {
			configure: func(o *facebook.Options) {
				o.SetUsePkce(true)
			},
			properties: func() *auth.Properties { return auth.NewProperties() },
			checkPresent: map[string]string{
				"code_challenge_method": "S256",
			},
			checkUrl: func(t *testing.T, u *url.URL) {
				assert.NotEmpty(t, u.Query().Get("code_challenge"))
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(tc.configure)
			h := newTestHandler(opts)
			initHandler(t, h)

			challengeUrl, err := h.BuildChallengeUrl(tc.properties(), "http://testhost/signin-facebook")
			require.NoError(t, err)

			parsed, err := url.Parse(challengeUrl)
			require.NoError(t, err)

			if tc.checkUrl != nil {
				tc.checkUrl(t, parsed)
			}
			for param, expected := range tc.checkPresent {
				assert.Equal(t, expected, parsed.Query().Get(param), "param %s", param)
			}
			for _, absent := range tc.checkAbsent {
				assert.False(t, parsed.Query().Has(absent), "param %s should be absent", absent)
			}
		})
	}
}

func TestFacebookChallengeRedirectEvent(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		customEvent   bool
		checkLocation func(*testing.T, *url.URL)
	}{
		"default event redirects to Facebook authorize endpoint": {
			customEvent: false,
			checkLocation: func(t *testing.T, u *url.URL) {
				assert.Equal(t, "www.facebook.com", u.Host)
				assert.Equal(t, "/v11.0/dialog/oauth", u.Path)
				assert.Equal(t, "code", u.Query().Get("response_type"))
			},
		},
		"custom event replaces the redirect": {
			customEvent: true,
			checkLocation: func(t *testing.T, u *url.URL) {
				assert.Equal(t, "/error", u.Path)
				assert.Equal(t, "test", u.Query().Get("custom"))
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := newTestOptions(func(o *facebook.Options) {
				if tc.customEvent {
					evts := oauthcore.NewEvents[*facebook.Options]()
					evts.OnRedirectToAuthorizationEndpoint = func(ctx *authevents.RedirectContext[*facebook.Options]) error {
						http.Redirect(ctx.Response, ctx.Request, "/error?custom=test", http.StatusFound)
						return nil
					}
					o.SetEvents(evts)
				}
			})
			h := newTestHandler(opts)
			_, w := initHandler(t, h)

			err := h.HandleChallenge(auth.NewProperties())
			require.NoError(t, err)

			require.Equal(t, http.StatusFound, w.Code)
			location, err := url.Parse(w.Header().Get("Location"))
			require.NoError(t, err)
			tc.checkLocation(t, location)
		})
	}
}

func TestFacebookHandlerConstruction(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(nil)
	h := newTestHandler(opts)
	initHandler(t, h)

	require.Same(t, opts, h.Options, "handler must resolve the exact options instance from the monitor")
	assert.Equal(t, "Facebook", h.Scheme.Name)
}

type mockTransportFunc func(req *http.Request) (*http.Response, error)

func (f mockTransportFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mockTransport(mockURL string) http.RoundTripper {
	parsed, _ := url.Parse(mockURL)
	return mockTransportFunc(func(req *http.Request) (*http.Response, error) {
		proxyReq := req.Clone(req.Context())
		proxyReq.URL.Scheme = parsed.Scheme
		proxyReq.URL.Host = parsed.Host
		return http.DefaultTransport.RoundTrip(proxyReq)
	})
}

func TestFacebookCreateTicket(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		userinfoStatus  int
		userinfoPayload map[string]any
		wantErr         bool
		wantErrContains string
		checkTicket     func(*testing.T, *auth.Ticket)
	}{
		"maps Facebook userinfo claims correctly": {
			userinfoStatus: http.StatusOK,
			userinfoPayload: map[string]any{
				"id":          "fb-user-id",
				"name":        "Test Name",
				"first_name":  "Test First",
				"middle_name": "Test Middle",
				"last_name":   "Test Last",
				"email":       "test@example.com",
				"birthday":    "01/01/2000",
				"gender":      "female",
				"link":        "https://www.facebook.com/test",
				"locale":      "en_US",
				"timezone":    "-8",
				"age_range":   map[string]any{"min": "21", "max": "65"},
				"location":    map[string]any{"name": "Seattle, Washington"},
			},
			checkTicket: func(t *testing.T, ticket *auth.Ticket) {
				require.NotNil(t, ticket)
				require.NotNil(t, ticket.Principal)
				expected := map[string]string{
					claimspkg.NameIdentifier:     "fb-user-id",
					claimspkg.Name:               "Test Name",
					claimspkg.GivenName:          "Test First",
					"urn:facebook:middle_name":   "Test Middle",
					claimspkg.Surname:            "Test Last",
					claimspkg.Email:              "test@example.com",
					claimspkg.DateOfBirth:        "01/01/2000",
					claimspkg.Gender:             "female",
					"urn:facebook:link":          "https://www.facebook.com/test",
					claimspkg.Locality:           "en_US",
					"urn:facebook:timezone":      "-8",
					"urn:facebook:age_range_min": "21",
					"urn:facebook:age_range_max": "65",
					"urn:facebook:location":      "Seattle, Washington",
				}
				for claimType, wantValue := range expected {
					claim := ticket.Principal.FindFirst(claimType)
					require.NotNil(t, claim, "claim type %s not found", claimType)
					assert.Equal(t, wantValue, claim.Value, "claim type %s", claimType)
				}
			},
		},
		"numeric values become text": {
			userinfoStatus: http.StatusOK,
			userinfoPayload: map[string]any{
				"id":        "fb-user-id",
				"age_range": map[string]any{"min": 21, "max": 65},
				"timezone":  -7,
			},
			checkTicket: func(t *testing.T, ticket *auth.Ticket) {
				require.NotNil(t, ticket)
				for claimType, want := range map[string]string{
					"urn:facebook:age_range_min": "21",
					"urn:facebook:age_range_max": "65",
					"urn:facebook:timezone":      "-7",
				} {
					claim := ticket.Principal.FindFirst(claimType)
					require.NotNil(t, claim, claimType)
					assert.Equal(t, want, claim.Value, claimType)
				}
			},
		},
		"returns error on non-200 userinfo response": {
			userinfoStatus:  http.StatusUnauthorized,
			userinfoPayload: map[string]any{"error": "invalid_token"},
			wantErr:         true,
			wantErrContains: "facebook: retrieving user information failed with status 401",
		},
		"returns error on server error from userinfo": {
			userinfoStatus:  http.StatusInternalServerError,
			userinfoPayload: map[string]any{},
			wantErr:         true,
			wantErrContains: "facebook: retrieving user information failed with status 500",
		},
		"rejects empty userinfo without a user id": {
			userinfoStatus:  http.StatusOK,
			userinfoPayload: map[string]any{},
			wantErr:         true,
			wantErrContains: "facebook: user information yields no user id",
		},
		"ticket has correct authentication scheme": {
			userinfoStatus: http.StatusOK,
			userinfoPayload: map[string]any{
				"id": "user-123",
			},
			checkTicket: func(t *testing.T, ticket *auth.Ticket) {
				require.NotNil(t, ticket)
				assert.Equal(t, "Facebook", ticket.Scheme)
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.userinfoStatus)
				body, _ := json.Marshal(tc.userinfoPayload)
				_, _ = w.Write(body)
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
			})

			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(
				claimspkg.WithAuthenticationType("Facebook"),
			)
			props := auth.NewProperties()
			tokens := &oauth.TokenResponse{AccessToken: "test-token", TokenType: "Bearer"}

			ticket, err := h.CreateTicket(identity, props, tokens)
			if tc.wantErr {
				require.Error(t, err)
				if tc.wantErrContains != "" {
					assert.Contains(t, err.Error(), tc.wantErrContains)
				}
				return
			}
			require.NoError(t, err)
			if tc.checkTicket != nil {
				tc.checkTicket(t, ticket)
			}
		})
	}
}

func TestFacebookUserInfoRequestShape(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		configure    func(*facebook.Options)
		checkRequest func(*testing.T, *url.URL, http.Header)
	}{
		"access token travels as query parameter not bearer header": {
			checkRequest: func(t *testing.T, u *url.URL, headers http.Header) {
				assert.Equal(t, "test-token", u.Query().Get("access_token"))
				assert.Empty(t, headers.Get("Authorization"))
			},
		},
		"appsecret_proof sent by default": {
			checkRequest: func(t *testing.T, u *url.URL, _ http.Header) {
				assert.NotEmpty(t, u.Query().Get("appsecret_proof"))
			},
		},
		"appsecret_proof omitted when disabled": {
			configure: func(o *facebook.Options) {
				o.SendAppSecretProof = false
			},
			checkRequest: func(t *testing.T, u *url.URL, _ http.Header) {
				assert.False(t, u.Query().Has("appsecret_proof"))
			},
		},
		"fields joined with comma separator": {
			checkRequest: func(t *testing.T, u *url.URL, _ http.Header) {
				assert.Equal(t, []string{"name,email,first_name,last_name"}, u.Query()["fields"])
			},
		},
		"appsecret_proof is lowercase hex HMAC-SHA256 of the access token": {
			checkRequest: func(t *testing.T, u *url.URL, _ http.Header) {
				// HMAC-SHA256(key="test-app-secret", msg="test-token") as lowercase hex.
				assert.Equal(t, "1ffbd1de283674b73b070b72f8e9d46c5ed998bd8a6b715fe09a7dc0abdb91e0", u.Query().Get("appsecret_proof"))
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var gotURL *url.URL
			var gotHeader http.Header
			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotURL = r.URL
				gotHeader = r.Header.Clone()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				body, _ := json.Marshal(map[string]any{"id": "u1"})
				_, _ = w.Write(body)
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
				if tc.configure != nil {
					tc.configure(o)
				}
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
			tokens := &oauth.TokenResponse{AccessToken: "test-token", TokenType: "Bearer"}
			_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
			require.NoError(t, err)

			require.NotNil(t, gotURL)
			tc.checkRequest(t, gotURL, gotHeader)
		})
	}
}

func TestFacebookAppSecretProofDeterministic(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	proofs := make([]string, 0, 2)
	mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proofs = append(proofs, r.URL.Query().Get("appsecret_proof"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		body, _ := json.Marshal(map[string]any{"id": "u1"})
		_, _ = w.Write(body)
	}))
	defer mockFacebook.Close()

	opts := newTestOptions(func(o *facebook.Options) {
		o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
	tokens := &oauth.TokenResponse{AccessToken: "stable-token", TokenType: "Bearer"}
	_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)
	_, err = h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, proofs, 2)
	assert.NotEmpty(t, proofs[0])
	assert.Equal(t, proofs[0], proofs[1], "same token and secret must yield the same proof")
	// HMAC-SHA256(key="test-app-secret", msg="stable-token") as lowercase hex.
	assert.Equal(t, "b4edbd285a55aca6f3cdefb8b895f8dd7f4bf8abca7eb90963bd2f9214f7130e", proofs[0])
}

func TestFacebookCustomUserInfoEndpointPreservesQuery(t *testing.T) {
	t.Parallel()

	var gotURL *url.URL
	mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		body, _ := json.Marshal(map[string]any{"id": "u1", "name": "N"})
		_, _ = w.Write(body)
	}))
	defer mockFacebook.Close()

	opts := newTestOptions(func(o *facebook.Options) {
		o.SetUserInformationEndpoint("https://graph.facebook.com/me?fields=email,timezone,picture")
		o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
	tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
	_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)

	require.NotNil(t, gotURL)
	assert.Equal(t, "/me", gotURL.Path)
	assert.Equal(t, "email,timezone,picture", gotURL.Query().Get("fields"))
	assert.Len(t, gotURL.Query()["fields"], 1, "configured fields must not be appended when the endpoint already carries fields")
	assert.True(t, gotURL.Query().Has("access_token"))
}

func TestFacebookCustomUserInfoEndpointEmptyFieldsUsesConfiguredFields(t *testing.T) {
	t.Parallel()

	var gotURL *url.URL
	mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"u1"}`))
	}))
	defer mockFacebook.Close()

	opts := newTestOptions(func(o *facebook.Options) {
		o.SetUserInformationEndpoint("https://graph.facebook.com/me?fields=")
		o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
	tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
	_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)

	require.NotNil(t, gotURL)
	assert.Equal(t, []string{"name,email,first_name,last_name"}, gotURL.Query()["fields"])
}

func TestFacebookStateRecoverableAndConsumedParamsExcluded(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(nil)
	h := newTestHandler(opts)
	initHandler(t, h)

	p := auth.NewProperties()
	redirect := "/after-login"
	p.SetRedirectUri(&redirect)

	challengeUrl, err := h.BuildChallengeUrl(p, "http://testhost/signin-facebook")
	require.NoError(t, err)

	parsed, err := url.Parse(challengeUrl)
	require.NoError(t, err)

	stateStr := parsed.Query().Get("state")
	require.NotEmpty(t, stateStr)

	stateProps := opts.StateDataFormat().Unprotect(stateStr)
	require.NotNil(t, stateProps, "state must round-trip through Unprotect")
	require.NotNil(t, stateProps.RedirectUri())
	assert.Equal(t, "/after-login", *stateProps.RedirectUri())
	assert.NotContains(t, stateProps.Items, oauth.ScopeKey)
}

func TestFacebookFieldsReturnsCopy(t *testing.T) {
	t.Parallel()

	opts := facebook.NewOptions()
	got := opts.Fields()
	got[0] = "mutated"
	_ = append(got[:1], "appended")

	assert.Equal(t, []string{"name", "email", "first_name", "last_name"}, opts.Fields())
}

func TestFacebookChallengeScopeIsCommaJoined(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(func(o *facebook.Options) {
		o.ClearScope()
		o.AddScope("foo")
		o.AddScope("bar")
	})
	h := newTestHandler(opts)
	_, w := initHandler(t, h)

	require.NoError(t, h.HandleChallenge(auth.NewProperties()))
	require.Equal(t, http.StatusFound, w.Code)

	location, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, []string{"foo,bar"}, location.Query()["scope"])
}

func TestFacebookCreateTicketRequiresAccessToken(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		tokens *oauth.TokenResponse
	}{
		"empty access token":           {tokens: &oauth.TokenResponse{AccessToken: "", TokenType: "Bearer"}},
		"nil token response":           {tokens: nil},
		"whitespace-only access token": {tokens: &oauth.TokenResponse{AccessToken: " \t ", TokenType: "Bearer"}},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var hits atomic.Int32
			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"u1"}`))
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
			ticket, err := h.CreateTicket(identity, auth.NewProperties(), tc.tokens)
			require.Error(t, err)
			assert.Nil(t, ticket)
			assert.True(t, strings.HasPrefix(err.Error(), "facebook: "), "error %q must carry the facebook: prefix", err.Error())
			assert.Equal(t, int32(0), hits.Load(), "no userinfo request may be sent without an access token")
		})
	}
}

// paddedJSONObject returns a valid JSON object of exactly size bytes, padded through a filler string field.
func paddedJSONObject(t *testing.T, size int) []byte {
	t.Helper()
	prefix := `{"id":"u1","pad":"`
	suffix := `"}`
	require.Greater(t, size, len(prefix)+len(suffix))
	body := prefix + strings.Repeat("a", size-len(prefix)-len(suffix)) + suffix
	require.Len(t, body, size)
	require.True(t, json.Valid([]byte(body)))
	return []byte(body)
}

func TestFacebookCreateTicketUserInfoSizeLimit(t *testing.T) {
	t.Parallel()

	const limit = 1 << 20

	tests := map[string]struct {
		size            int
		wantErrContains string
	}{
		"body of exactly 1 MiB is accepted": {size: limit},
		"body over 1 MiB is rejected":       {size: limit + 1, wantErrContains: "exceeds"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			body := paddedJSONObject(t, tc.size)
			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
			tokens := &oauth.TokenResponse{AccessToken: "test-token", TokenType: "Bearer"}
			ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
			if tc.wantErrContains != "" {
				require.Error(t, err)
				assert.Nil(t, ticket)
				assert.Contains(t, err.Error(), tc.wantErrContains)
				assert.True(t, strings.HasPrefix(err.Error(), "facebook: "))
				return
			}
			require.NoError(t, err)
			require.NotNil(t, ticket)
			claim := ticket.Principal.FindFirst(claimspkg.NameIdentifier)
			require.NotNil(t, claim)
			assert.Equal(t, "u1", claim.Value)
		})
	}
}

func TestFacebookCreateTicketCreatingTicketEvent(t *testing.T) {
	t.Parallel()

	errVeto := errors.New("email domain rejected")

	tests := map[string]struct {
		onCreatingTicket func(*oauthcore.CreatingTicketContext[*facebook.Options]) error
		wantErr          error
	}{
		"default event issues a ticket": {},
		"event error vetoes the ticket": {
			onCreatingTicket: func(*oauthcore.CreatingTicketContext[*facebook.Options]) error {
				return errVeto
			},
			wantErr: errVeto,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"u1","email":"u1@example.com"}`))
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
				evts := oauthcore.NewEvents[*facebook.Options]()
				if tc.onCreatingTicket != nil {
					evts.OnCreatingTicket = tc.onCreatingTicket
				}
				o.SetEvents(evts)
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
			tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
			ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)

			if tc.wantErr != nil {
				require.Error(t, err)
				assert.Nil(t, ticket)
				assert.ErrorIs(t, err, tc.wantErr)
				assert.True(t, strings.HasPrefix(err.Error(), "facebook: "), "error %q must carry the facebook: prefix", err.Error())
				return
			}
			require.NoError(t, err)
			require.NotNil(t, ticket)
			assert.Equal(t, "Facebook", ticket.Scheme)
		})
	}
}

func TestFacebookCreateTicketRequiresNameIdentifier(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		payload          string
		onCreatingTicket func(*oauthcore.CreatingTicketContext[*facebook.Options]) error
		wantErr          string
		wantID           string
	}{
		"id present issues a ticket": {
			payload: `{"id":"u1"}`,
			wantID:  "u1",
		},
		"missing id yields no user id": {
			payload: `{}`,
			wantErr: "facebook: user information yields no user id",
		},
		"whitespace id yields an empty user id": {
			payload: `{"id":"  "}`,
			wantErr: "facebook: user information yields an empty user id",
		},
		"numeric id is skipped by claim action and yields no user id": {
			payload: `{"id":123}`,
			wantErr: "facebook: user information yields no user id",
		},
		"creating ticket event supplies the user id": {
			payload: `{}`,
			onCreatingTicket: func(ctx *oauthcore.CreatingTicketContext[*facebook.Options]) error {
				ctx.Identity().AddClaim(claimspkg.NewClaim(
					claimspkg.WithClaimType(claimspkg.NameIdentifier),
					claimspkg.WithClaimValue("event-id"),
				))
				return nil
			},
			wantID: "event-id",
		},
		"non-string id from event yields an empty user id": {
			payload: `{}`,
			onCreatingTicket: func(ctx *oauthcore.CreatingTicketContext[*facebook.Options]) error {
				ctx.Identity().AddClaim(claimspkg.NewClaim(
					claimspkg.WithClaimType(claimspkg.NameIdentifier),
					claimspkg.WithClaimValue(123),
				))
				return nil
			},
			wantErr: "facebook: user information yields an empty user id",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.payload))
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
				evts := oauthcore.NewEvents[*facebook.Options]()
				if tc.onCreatingTicket != nil {
					evts.OnCreatingTicket = tc.onCreatingTicket
				}
				o.SetEvents(evts)
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
			tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
			ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)

			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Nil(t, ticket)
				assert.EqualError(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, ticket)
			claim := ticket.Principal.FindFirst(claimspkg.NameIdentifier)
			require.NotNil(t, claim)
			assert.Equal(t, tc.wantID, claim.Value)
		})
	}
}

func TestFacebookCustomUserInfoEndpointReplacesTokenParams(t *testing.T) {
	t.Parallel()

	var gotURL *url.URL
	mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"u1"}`))
	}))
	defer mockFacebook.Close()

	opts := newTestOptions(func(o *facebook.Options) {
		o.SetUserInformationEndpoint("https://graph.facebook.com/me?access_token=stale&appsecret_proof=stale")
		o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
	tokens := &oauth.TokenResponse{AccessToken: "fresh-token", TokenType: "Bearer"}
	_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)

	mac := hmac.New(sha256.New, []byte("test-app-secret"))
	mac.Write([]byte("fresh-token"))
	wantProof := hex.EncodeToString(mac.Sum(nil))

	require.NotNil(t, gotURL)
	query := gotURL.Query()
	assert.Equal(t, []string{"fresh-token"}, query["access_token"])
	assert.Equal(t, []string{wantProof}, query["appsecret_proof"])
}

func TestFacebookCustomUserInfoEndpointDropsStaleProofWhenDisabled(t *testing.T) {
	t.Parallel()

	var gotURL *url.URL
	mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"u1"}`))
	}))
	defer mockFacebook.Close()

	opts := newTestOptions(func(o *facebook.Options) {
		o.SendAppSecretProof = false
		o.SetUserInformationEndpoint("https://graph.facebook.com/me?access_token=stale&appsecret_proof=stale&fields=email")
		o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
	tokens := &oauth.TokenResponse{AccessToken: "fresh-token", TokenType: "Bearer"}
	_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)

	require.NotNil(t, gotURL)
	query := gotURL.Query()
	assert.False(t, query.Has("appsecret_proof"), "stale appsecret_proof must not be sent when SendAppSecretProof is disabled")
	assert.Equal(t, []string{"fresh-token"}, query["access_token"])
	assert.Equal(t, []string{"email"}, query["fields"])
}

func TestFacebookCustomUserInfoEndpointDropsAppSecretTime(t *testing.T) {
	t.Parallel()

	mac := hmac.New(sha256.New, []byte("test-app-secret"))
	mac.Write([]byte("fresh-token"))
	wantProof := hex.EncodeToString(mac.Sum(nil))

	tests := []struct {
		name       string
		sendProof  bool
		wantProofs []string
	}{
		{name: "proof enabled", sendProof: true, wantProofs: []string{wantProof}},
		{name: "proof disabled", sendProof: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gotURL *url.URL
			mockFacebook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotURL = r.URL
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"u1"}`))
			}))
			defer mockFacebook.Close()

			opts := newTestOptions(func(o *facebook.Options) {
				// The enabled case relies on the default, so only turn the option off.
				if !tc.sendProof {
					o.SendAppSecretProof = false
				}
				o.SetUserInformationEndpoint("https://graph.facebook.com/me?access_token=stale&appsecret_proof=stale&appsecret_time=1700000000&fields=email")
				o.SetBackchannelHttpHandler(mockTransport(mockFacebook.URL))
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Facebook"))
			tokens := &oauth.TokenResponse{AccessToken: "fresh-token", TokenType: "Bearer"}
			_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
			require.NoError(t, err)

			require.NotNil(t, gotURL)
			query := gotURL.Query()
			assert.False(t, query.Has("appsecret_time"), "stale appsecret_time must not be sent")
			assert.Equal(t, tc.wantProofs, query["appsecret_proof"])
			assert.Equal(t, []string{"fresh-token"}, query["access_token"])
			assert.Equal(t, []string{"email"}, query["fields"])
		})
	}
}
