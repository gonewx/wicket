// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package google_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/google"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	claimspkg "github.com/gonewx/wicket/claims"
	svcimpl "github.com/gonewx/wicket/services/impl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type staticOptionsMonitor struct {
	opts *google.Options
}

func (m *staticOptionsMonitor) CurrentValue() (*google.Options, error) {
	return m.opts, nil
}

func (m *staticOptionsMonitor) Get(_ string) (*google.Options, error) {
	return m.opts, nil
}

func newTestOptions(configure func(*google.Options)) *google.Options {
	opts := google.NewOptions()
	opts.SetClientId("test-client-id")
	opts.SetClientSecret("test-client-secret")

	dpProvider := svcimpl.NewDataProtectionProvider()
	pc := oauthcore.NewPostConfigureOptions[*google.Options](dpProvider)
	// A state format that needs no login to be started.
	opts.SetStateDataFormat(authcore.NewPropertiesDataFormat(dpProvider.Create("state")))
	if configure != nil {
		configure(opts)
	}
	_ = pc.PostConfigure("Google", opts)
	return opts
}

// fixedClock pins the handler's time source so tests never read the wall clock.
type fixedClock struct {
	at time.Time
}

func (c fixedClock) Now() time.Time { return c.at }

func newTestHandler(opts *google.Options) *google.Handler {
	mon := &staticOptionsMonitor{opts: opts}
	logger := slog.Default()
	clock := fixedClock{at: time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)}
	return google.NewHandler(mon, logger, clock)
}

func initHandler(t *testing.T, h *google.Handler) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://testhost/challenge", nil)
	w := httptest.NewRecorder()
	scheme := &auth.Scheme{Name: "Google", HandlerType: "GoogleHandler"}
	err := h.Initialize(req, w, scheme)
	require.NoError(t, err)
}

func TestGoogleOptionsDefaults(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		check func(*testing.T, *google.Options)
	}{
		"callback path is /signin-google": {
			check: func(t *testing.T, o *google.Options) {
				assert.Equal(t, "/signin-google", o.CallbackPath())
			},
		},
		"authorization endpoint is Google OAuth2": {
			check: func(t *testing.T, o *google.Options) {
				assert.Equal(t, "https://accounts.google.com/o/oauth2/v2/auth", o.AuthorizationEndpoint())
			},
		},
		"token endpoint is Google OAuth2": {
			check: func(t *testing.T, o *google.Options) {
				assert.Equal(t, "https://oauth2.googleapis.com/token", o.TokenEndpoint())
			},
		},
		"userinfo endpoint is Google API v2": {
			check: func(t *testing.T, o *google.Options) {
				assert.Equal(t, "https://www.googleapis.com/oauth2/v2/userinfo", o.UserInformationEndpoint())
			},
		},
		"default scopes are openid profile email": {
			check: func(t *testing.T, o *google.Options) {
				scopes := o.Scope()
				assert.Equal(t, []string{"openid", "profile", "email"}, scopes)
			},
		},
		"has six claim actions": {
			check: func(t *testing.T, o *google.Options) {
				assert.Len(t, o.ClaimActions(), 6)
			},
		},
		"New factory creates valid instance": {
			check: func(t *testing.T, o *google.Options) {
				fresh := o.New()
				assert.NotNil(t, fresh)
				assert.Equal(t, "/signin-google", fresh.CallbackPath())
			},
		},
		"authentication scheme constant matches": {
			check: func(t *testing.T, _ *google.Options) {
				assert.Equal(t, "Google", google.AuthenticationScheme)
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := google.NewOptions()
			tc.check(t, opts)
		})
	}
}

func TestGoogleChallengeProperties(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		setup func(*google.ChallengeProperties)
		check func(*testing.T, *google.ChallengeProperties)
	}{
		"access type round-trips": {
			setup: func(cp *google.ChallengeProperties) { cp.SetAccessType("offline") },
			check: func(t *testing.T, cp *google.ChallengeProperties) {
				assert.Equal(t, "offline", cp.AccessType())
			},
		},
		"approval prompt round-trips": {
			setup: func(cp *google.ChallengeProperties) { cp.SetApprovalPrompt("force") },
			check: func(t *testing.T, cp *google.ChallengeProperties) {
				assert.Equal(t, "force", cp.ApprovalPrompt())
			},
		},
		"include granted scopes round-trips": {
			setup: func(cp *google.ChallengeProperties) { cp.SetIncludeGrantedScopes(true) },
			check: func(t *testing.T, cp *google.ChallengeProperties) {
				assert.True(t, cp.IncludeGrantedScopes())
			},
		},
		"login hint round-trips": {
			setup: func(cp *google.ChallengeProperties) { cp.SetLoginHint("user@example.com") },
			check: func(t *testing.T, cp *google.ChallengeProperties) {
				assert.Equal(t, "user@example.com", cp.LoginHint())
			},
		},
		"prompt round-trips": {
			setup: func(cp *google.ChallengeProperties) { cp.SetPrompt("consent") },
			check: func(t *testing.T, cp *google.ChallengeProperties) {
				assert.Equal(t, "consent", cp.Prompt())
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cp := google.NewChallengeProperties()
			tc.setup(cp)
			tc.check(t, cp)
		})
	}
}

func TestGoogleChallengePropertiesMissingKeys(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*testing.T, *google.ChallengeProperties){
		"access type":            func(t *testing.T, cp *google.ChallengeProperties) { assert.Empty(t, cp.AccessType()) },
		"approval prompt":        func(t *testing.T, cp *google.ChallengeProperties) { assert.Empty(t, cp.ApprovalPrompt()) },
		"include granted scopes": func(t *testing.T, cp *google.ChallengeProperties) { assert.False(t, cp.IncludeGrantedScopes()) },
		"login hint":             func(t *testing.T, cp *google.ChallengeProperties) { assert.Empty(t, cp.LoginHint()) },
		"prompt":                 func(t *testing.T, cp *google.ChallengeProperties) { assert.Empty(t, cp.Prompt()) },
	}

	for name, check := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cp := google.NewChallengeProperties()
			assert.NotPanics(t, func() { check(t, cp) })
		})
	}
}

func TestGoogleBuildChallengeUrl(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		configure    func(*google.Options)
		properties   func() *auth.Properties
		redirectUri  string
		checkUrl     func(*testing.T, *url.URL)
		checkAbsent  []string
		checkPresent map[string]string
	}{
		"redirects to Google authorization endpoint": {
			configure:   nil,
			properties:  func() *auth.Properties { return auth.NewProperties() },
			redirectUri: "http://testhost/signin-google",
			checkUrl: func(t *testing.T, u *url.URL) {
				u.RawQuery = ""
				assert.Equal(t, "https://accounts.google.com/o/oauth2/v2/auth", u.String())
			},
		},
		"includes required parameters": {
			configure:   nil,
			properties:  func() *auth.Properties { return auth.NewProperties() },
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"response_type": "code",
				"client_id":     "test-client-id",
				"redirect_uri":  "http://testhost/signin-google",
			},
			checkUrl: func(t *testing.T, u *url.URL) {
				q := u.Query()
				assert.NotEmpty(t, q.Get("scope"))
				assert.NotEmpty(t, q.Get("state"))
			},
		},
		"default scope is openid profile email": {
			configure:   nil,
			properties:  func() *auth.Properties { return auth.NewProperties() },
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"scope": "openid profile email",
			},
		},
		"omits optional params by default": {
			configure:   nil,
			properties:  func() *auth.Properties { return auth.NewProperties() },
			redirectUri: "http://testhost/signin-google",
			checkAbsent: []string{"access_type", "prompt", "approval_prompt", "login_hint", "include_granted_scopes"},
		},
		"includes access_type from options": {
			configure: func(o *google.Options) {
				at := "offline"
				o.AccessType = &at
			},
			properties:  func() *auth.Properties { return auth.NewProperties() },
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"access_type": "offline",
			},
		},
		"challenge properties params map to URL query args": {
			configure: nil,
			properties: func() *auth.Properties {
				cp := google.NewChallengeProperties()
				cp.SetAccessType("offline")
				cp.SetApprovalPrompt("force")
				cp.SetPrompt("consent")
				cp.SetLoginHint("test@example.com")
				cp.SetIncludeGrantedScopes(false)
				return cp.Properties
			},
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"access_type":            "offline",
				"approval_prompt":        "force",
				"prompt":                 "consent",
				"login_hint":             "test@example.com",
				"include_granted_scopes": "false",
			},
		},
		"items params map to URL query args": {
			configure: nil,
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.Items["access_type"] = "offline"
				p.Items["approval_prompt"] = "force"
				p.Items["prompt"] = "consent"
				p.Items["login_hint"] = "test@example.com"
				p.Items["include_granted_scopes"] = "false"
				return p
			},
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"access_type":            "offline",
				"approval_prompt":        "force",
				"prompt":                 "consent",
				"login_hint":             "test@example.com",
				"include_granted_scopes": "false",
			},
		},
		"typed parameters override items": {
			configure: nil,
			properties: func() *auth.Properties {
				cp := google.NewChallengeProperties()
				cp.Items["prompt"] = "select_account"
				cp.Items["login_hint"] = "old@example.com"
				cp.SetPrompt("consent")
				cp.SetLoginHint("new@example.com")
				return cp.Properties
			},
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"prompt":     "consent",
				"login_hint": "new@example.com",
			},
		},
		"custom scope from properties overrides default": {
			configure: nil,
			properties: func() *auth.Properties {
				cp := google.NewChallengeProperties()
				cp.SetScope([]string{"openid", "https://www.googleapis.com/auth/plus.login"})
				return cp.Properties
			},
			redirectUri: "http://testhost/signin-google",
			checkPresent: map[string]string{
				"scope": "openid https://www.googleapis.com/auth/plus.login",
			},
		},
		"properties items consumed and not serialized into state": {
			configure: nil,
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.Items["access_type"] = "offline"
				p.Items["prompt"] = "consent"
				return p
			},
			redirectUri: "http://testhost/signin-google",
			checkUrl: func(t *testing.T, u *url.URL) {
				assert.Equal(t, "offline", u.Query().Get("access_type"))
				assert.Equal(t, "consent", u.Query().Get("prompt"))
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(tc.configure)
			h := newTestHandler(opts)
			initHandler(t, h)

			challengeUrl, err := h.BuildChallengeUrl(tc.properties(), tc.redirectUri)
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

func TestGoogleBuildChallengeUrlErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		configure       func(*google.Options)
		properties      func() *auth.Properties
		wantErrContains string
	}{
		"empty authorization endpoint": {
			configure:       func(o *google.Options) { o.SetAuthorizationEndpoint("") },
			properties:      func() *auth.Properties { return auth.NewProperties() },
			wantErrContains: "authorization endpoint",
		},
		"relative authorization endpoint": {
			configure:       func(o *google.Options) { o.SetAuthorizationEndpoint("/auth") },
			properties:      func() *auth.Properties { return auth.NewProperties() },
			wantErrContains: "authorization endpoint",
		},
		"login hint of wrong type": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(google.LoginHintKey, 123)
				return p
			},
			wantErrContains: google.LoginHintKey,
		},
		"prompt of wrong type": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(google.PromptParameterKey, true)
				return p
			},
			wantErrContains: google.PromptParameterKey,
		},
		"approval prompt of wrong type": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(google.ApprovalPromptKey, 1)
				return p
			},
			wantErrContains: google.ApprovalPromptKey,
		},
		"access type of wrong type": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(google.AccessTypeKey, []string{"offline"})
				return p
			},
			wantErrContains: google.AccessTypeKey,
		},
		"scope as string": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(oauth.ScopeKey, "openid email")
				return p
			},
			wantErrContains: oauth.ScopeKey,
		},
		"include granted scopes as string": {
			properties: func() *auth.Properties {
				p := auth.NewProperties()
				p.SetParameter(google.IncludeGrantedScopesKey, "true")
				return p
			},
			wantErrContains: google.IncludeGrantedScopesKey,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(tc.configure)
			h := newTestHandler(opts)
			initHandler(t, h)

			challengeUrl, err := h.BuildChallengeUrl(tc.properties(), "http://testhost/signin-google")
			require.Error(t, err)
			assert.Empty(t, challengeUrl)
			assert.Contains(t, err.Error(), tc.wantErrContains)
			assert.True(t, strings.HasPrefix(err.Error(), "google: "), "error %q lacks google prefix", err.Error())
		})
	}
}

// failingStateFormat is a SecureDataFormat whose Protect always fails with err.
type failingStateFormat struct {
	err error
}

func (f failingStateFormat) Protect(*auth.Properties) (string, error) { return "", f.err }
func (f failingStateFormat) ProtectWithPurpose(*auth.Properties, string) (string, error) {
	return "", f.err
}
func (failingStateFormat) Unprotect(string) *auth.Properties                    { return nil }
func (failingStateFormat) UnprotectWithPurpose(string, string) *auth.Properties { return nil }

// TestGoogleBuildChallengeUrlStateProtectError makes the state data format
// fail: BuildChallengeUrl returns no URL and an error wrapping the format's
// error, rather than a challenge without state (DW-192).
func TestGoogleBuildChallengeUrlStateProtectError(t *testing.T) {
	t.Parallel()

	protectErr := errors.New("test: state cannot be protected")
	opts := newTestOptions(nil)
	opts.SetStateDataFormat(failingStateFormat{err: protectErr})
	h := newTestHandler(opts)
	initHandler(t, h)

	challengeUrl, err := h.BuildChallengeUrl(auth.NewProperties(), "http://testhost/signin-google")
	require.ErrorIs(t, err, protectErr)
	assert.Empty(t, challengeUrl)
	assert.True(t, strings.HasPrefix(err.Error(), "google: protecting state: "), "error %q lacks google prefix", err.Error())
}

func TestGoogleBuildChallengeUrlNilParameterFallsBack(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(nil)
	h := newTestHandler(opts)
	initHandler(t, h)

	p := auth.NewProperties()
	p.SetParameter(google.LoginHintKey, nil)
	p.Items[google.LoginHintKey] = "item@example.com"

	challengeUrl, err := h.BuildChallengeUrl(p, "http://testhost/signin-google")
	require.NoError(t, err)
	parsed, err := url.Parse(challengeUrl)
	require.NoError(t, err)
	assert.Equal(t, "item@example.com", parsed.Query().Get(google.LoginHintKey))
}

func TestGoogleBuildChallengeUrlPkce(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		usePkce    bool
		properties *auth.Properties
	}{
		"pkce enabled":             {usePkce: true, properties: auth.NewProperties()},
		"pkce enabled, nil items":  {usePkce: true, properties: &auth.Properties{}}, // DW-576
		"pkce disabled by default": {usePkce: false, properties: auth.NewProperties()},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := newTestOptions(func(o *google.Options) {
				if tc.usePkce {
					o.SetUsePkce(true)
				}
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			challengeUrl, err := h.BuildChallengeUrl(tc.properties, "http://testhost/signin-google")
			require.NoError(t, err)
			parsed, err := url.Parse(challengeUrl)
			require.NoError(t, err)
			q := parsed.Query()

			stateProps := opts.StateDataFormat().Unprotect(q.Get("state"))
			require.NotNil(t, stateProps)

			if !tc.usePkce {
				assert.False(t, q.Has(oauth.CodeChallengeKey))
				assert.False(t, q.Has(oauth.CodeChallengeMethodKey))
				assert.NotContains(t, stateProps.Items, oauth.CodeVerifierKey)
				return
			}

			verifier := stateProps.Items[oauth.CodeVerifierKey]
			require.NotEmpty(t, verifier)
			raw, err := base64.RawURLEncoding.DecodeString(verifier)
			require.NoError(t, err)
			assert.Len(t, raw, 32)

			sum := sha256.Sum256([]byte(verifier))
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), q.Get(oauth.CodeChallengeKey))
			assert.Equal(t, oauth.CodeChallengeMethodS256, q.Get(oauth.CodeChallengeMethodKey))
		})
	}
}

func TestGoogleCreateTicket(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		userinfoStatus  int
		userinfoPayload map[string]any
		rawBody         *string
		configure       func(*google.Options)
		wantErr         bool
		wantErrContains string
		checkTicket     func(*testing.T, *auth.Ticket)
	}{
		"maps Google userinfo claims correctly": {
			userinfoStatus: http.StatusOK,
			userinfoPayload: map[string]any{
				"id":          "test-user-id",
				"name":        "Test Name",
				"given_name":  "Test Given",
				"family_name": "Test Family",
				"link":        "https://plus.google.com/test",
				"email":       "test@example.com",
			},
			checkTicket: func(t *testing.T, ticket *auth.Ticket) {
				require.NotNil(t, ticket)
				require.NotNil(t, ticket.Principal)
				claims := ticket.Principal.Claims()
				findClaim := func(ct string) string {
					for _, c := range claims {
						if c.Type == ct {
							s, _ := c.Value.(string)
							return s
						}
					}
					return ""
				}
				assert.Equal(t, "test-user-id", findClaim(claimspkg.NameIdentifier))
				assert.Equal(t, "Test Name", findClaim(claimspkg.Name))
				assert.Equal(t, "Test Given", findClaim(claimspkg.GivenName))
				assert.Equal(t, "Test Family", findClaim(claimspkg.Surname))
				assert.Equal(t, "test@example.com", findClaim(claimspkg.Email))
				assert.Equal(t, "https://plus.google.com/test", findClaim("urn:google:profile"))
			},
		},
		"returns error on non-200 userinfo response": {
			userinfoStatus:  http.StatusUnauthorized,
			userinfoPayload: map[string]any{"error": "invalid_token"},
			wantErr:         true,
			wantErrContains: "401",
		},
		"returns error on server error from userinfo": {
			userinfoStatus:  http.StatusInternalServerError,
			userinfoPayload: map[string]any{},
			wantErr:         true,
			wantErrContains: "500",
		},
		"rejects empty userinfo object": {
			userinfoStatus:  http.StatusOK,
			userinfoPayload: map[string]any{},
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects empty userinfo body": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(""),
			wantErr:         true,
			wantErrContains: "empty",
		},
		"rejects non-JSON userinfo body": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr("<html>not json</html>"),
			wantErr:         true,
			wantErrContains: "JSON object",
		},
		"rejects JSON array userinfo body": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`[{"id":"u1"}]`),
			wantErr:         true,
			wantErrContains: "JSON object",
		},
		"rejects JSON null userinfo body": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr("null"),
			wantErr:         true,
			wantErrContains: "JSON object",
		},
		"rejects userinfo without id": {
			userinfoStatus:  http.StatusOK,
			userinfoPayload: map[string]any{"name": "No Id"},
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects userinfo with empty id": {
			userinfoStatus:  http.StatusOK,
			userinfoPayload: map[string]any{"id": ""},
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects userinfo with null id": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`{"id":null,"name":"Null Id"}`),
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects userinfo with numeric id": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`{"id":123}`),
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects userinfo with boolean id": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`{"id":true}`),
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects userinfo with object id": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`{"id":{}}`),
			wantErr:         true,
			wantErrContains: "user id",
		},
		"rejects userinfo whose first duplicate id is empty": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`{"id":"","id":"u1"}`),
			wantErr:         true,
			wantErrContains: "user id",
		},
		"accepts remapped name identifier claim action": {
			userinfoStatus: http.StatusOK,
			rawBody:        ptr(`{"sub":"s1"}`),
			configure: func(o *google.Options) {
				o.SetClaimActions([]oauth.ClaimAction{oauth.NewJsonKeyClaimAction(claimspkg.NameIdentifier, "sub")})
			},
			checkTicket: func(t *testing.T, ticket *auth.Ticket) {
				require.NotNil(t, ticket)
				claim := ticket.Principal.FindFirst(claimspkg.NameIdentifier)
				require.NotNil(t, claim)
				assert.Equal(t, "s1", claim.Value)
			},
		},
		"rejects oversized userinfo body": {
			userinfoStatus:  http.StatusOK,
			rawBody:         ptr(`{"id":"u1","pad":"` + strings.Repeat("a", 1<<20) + `"}`),
			wantErr:         true,
			wantErrContains: "exceeds",
		},
		"ticket has correct authentication scheme": {
			userinfoStatus: http.StatusOK,
			userinfoPayload: map[string]any{
				"id": "user-123",
			},
			checkTicket: func(t *testing.T, ticket *auth.Ticket) {
				require.NotNil(t, ticket)
				assert.Equal(t, "Google", ticket.Scheme)
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.userinfoStatus)
				if tc.rawBody != nil {
					_, _ = w.Write([]byte(*tc.rawBody))
					return
				}
				body, _ := json.Marshal(tc.userinfoPayload)
				_, _ = w.Write(body)
			}))
			defer mockGoogle.Close()

			opts := newTestOptions(func(o *google.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockGoogle.URL))
				if tc.configure != nil {
					tc.configure(o)
				}
			})

			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(
				claimspkg.WithAuthenticationType("Google"),
			)
			props := auth.NewProperties()
			tokens := &oauth.TokenResponse{AccessToken: "test-token", TokenType: "Bearer"}

			ticket, err := h.CreateTicket(identity, props, tokens)
			if tc.wantErr {
				require.Error(t, err)
				assert.Nil(t, ticket)
				assert.True(t, strings.HasPrefix(err.Error(), "google: "), "error %q lacks google prefix", err.Error())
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

func TestGoogleCreateTicketBackchannelFailure(t *testing.T) {
	t.Parallel()

	failing := mockTransportFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("backchannel unavailable")
	})

	opts := newTestOptions(func(o *google.Options) {
		o.SetBackchannelHttpHandler(failing)
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Google"))
	tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
	ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.Error(t, err)
	assert.Nil(t, ticket)
	assert.True(t, strings.HasPrefix(err.Error(), "google: "), "error %q lacks google prefix", err.Error())
}

func TestGoogleExchangeCodeSendsPkceVerifier(t *testing.T) {
	t.Parallel()

	var postedForm url.Values
	mockToken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		postedForm = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer","expires_in":3600}`))
	}))
	defer mockToken.Close()

	opts := newTestOptions(func(o *google.Options) {
		o.SetUsePkce(true)
		o.SetBackchannelHttpHandler(mockTransport(mockToken.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	redirectUri := "http://testhost/signin-google"
	challengeUrl, err := h.BuildChallengeUrl(auth.NewProperties(), redirectUri)
	require.NoError(t, err)
	parsed, err := url.Parse(challengeUrl)
	require.NoError(t, err)
	codeChallenge := parsed.Query().Get(oauth.CodeChallengeKey)
	require.NotEmpty(t, codeChallenge)

	props := opts.StateDataFormat().Unprotect(parsed.Query().Get("state"))
	require.NotNil(t, props)
	require.Contains(t, props.Items, oauth.CodeVerifierKey)

	_, err = h.ExchangeCode(oauthcore.NewCodeExchangeContext(props, "auth-code", redirectUri))
	require.NoError(t, err)

	require.NotNil(t, postedForm)
	verifier := postedForm.Get(oauth.CodeVerifierKey)
	require.NotEmpty(t, verifier)
	sum := sha256.Sum256([]byte(verifier))
	assert.Equal(t, codeChallenge, base64.RawURLEncoding.EncodeToString(sum[:]))
	assert.NotContains(t, props.Items, oauth.CodeVerifierKey)
}

func TestGoogleHandlerConstruction(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(nil)
	h := newTestHandler(opts)
	assert.NotNil(t, h)
	assert.NotNil(t, h.Handler)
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

func TestGoogleCreateTicketBearerTokenSent(t *testing.T) {
	t.Parallel()

	var receivedAuth string
	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		body, _ := json.Marshal(map[string]any{"id": "u1"})
		_, _ = w.Write(body)
	}))
	defer mockGoogle.Close()

	opts := newTestOptions(func(o *google.Options) {
		o.SetBackchannelHttpHandler(mockTransport(mockGoogle.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Google"))
	tokens := &oauth.TokenResponse{AccessToken: "my-access-token", TokenType: "Bearer"}
	_, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)
	assert.Equal(t, "Bearer my-access-token", receivedAuth)
}

func TestGoogleDefaultConstants(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		got  string
		want string
	}{
		"display name": {
			got: google.DisplayName, want: "Google",
		},
		"authorization endpoint": {
			got: google.AuthorizationEndpoint, want: "https://accounts.google.com/o/oauth2/v2/auth",
		},
		"token endpoint": {
			got: google.TokenEndpoint, want: "https://oauth2.googleapis.com/token",
		},
		"userinfo endpoint": {
			got: google.UserInformationEndpoint, want: "https://www.googleapis.com/oauth2/v2/userinfo",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, tc.got)
		})
	}
}

func TestGoogleBuildChallengeUrlStateNotContainConsumedParams(t *testing.T) {
	t.Parallel()

	opts := newTestOptions(nil)
	h := newTestHandler(opts)
	initHandler(t, h)

	p := auth.NewProperties()
	p.Items["access_type"] = "offline"
	p.Items["prompt"] = "consent"
	p.Items["login_hint"] = "user@test.com"

	challengeUrl, err := h.BuildChallengeUrl(p, "http://testhost/signin-google")
	require.NoError(t, err)

	parsed, err := url.Parse(challengeUrl)
	require.NoError(t, err)

	assert.Equal(t, "offline", parsed.Query().Get("access_type"))
	assert.Equal(t, "consent", parsed.Query().Get("prompt"))

	stateStr := parsed.Query().Get("state")
	assert.NotEmpty(t, stateStr)

	stateProps := opts.StateDataFormat().Unprotect(stateStr)
	require.NotNil(t, stateProps, "state must be recoverable via Unprotect for the consumed-params assertions to hold")
	assert.NotContains(t, stateProps.Items, "access_type")
	assert.NotContains(t, stateProps.Items, "prompt")
	assert.NotContains(t, stateProps.Items, "login_hint")
}

func TestGoogleClaimActionsMappings(t *testing.T) {
	t.Parallel()

	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		body, _ := json.Marshal(map[string]any{
			"id":          "uid-42",
			"name":        "Jane Doe",
			"given_name":  "Jane",
			"family_name": "Doe",
			"link":        "https://profiles.google.com/jane",
			"email":       "jane@example.com",
		})
		_, _ = w.Write(body)
	}))
	defer mockGoogle.Close()

	expected := map[string]string{
		claimspkg.NameIdentifier: "uid-42",
		claimspkg.Name:           "Jane Doe",
		claimspkg.GivenName:      "Jane",
		claimspkg.Surname:        "Doe",
		"urn:google:profile":     "https://profiles.google.com/jane",
		claimspkg.Email:          "jane@example.com",
	}

	opts := newTestOptions(func(o *google.Options) {
		o.SetBackchannelHttpHandler(mockTransport(mockGoogle.URL))
	})
	h := newTestHandler(opts)
	initHandler(t, h)

	identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Google"))
	tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
	ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)
	require.NoError(t, err)

	for claimType, wantValue := range expected {
		t.Run(strings.ReplaceAll(claimType, "/", "_"), func(t *testing.T) {
			claim := ticket.Principal.FindFirst(claimType)
			require.NotNil(t, claim, "claim type %s not found", claimType)
			assert.Equal(t, wantValue, claim.Value)
		})
	}
}

func ptr(s string) *string { return &s }

func TestGoogleCreateTicketCreatingTicketEvent(t *testing.T) {
	t.Parallel()

	errVeto := errors.New("email domain rejected")

	tests := map[string]struct {
		onCreatingTicket func(*oauthcore.CreatingTicketContext[*google.Options]) error
		wantErr          error
	}{
		"default event issues a ticket": {},
		"event error vetoes the ticket": {
			onCreatingTicket: func(*oauthcore.CreatingTicketContext[*google.Options]) error {
				return errVeto
			},
			wantErr: errVeto,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"u1","email":"u1@example.com"}`))
			}))
			defer mockGoogle.Close()

			opts := newTestOptions(func(o *google.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockGoogle.URL))
				evts := oauthcore.NewEvents[*google.Options]()
				if tc.onCreatingTicket != nil {
					evts.OnCreatingTicket = tc.onCreatingTicket
				}
				o.SetEvents(evts)
			})
			h := newTestHandler(opts)
			initHandler(t, h)

			identity := claimspkg.NewClaimsIdentity(claimspkg.WithAuthenticationType("Google"))
			tokens := &oauth.TokenResponse{AccessToken: "tok", TokenType: "Bearer"}
			ticket, err := h.CreateTicket(identity, auth.NewProperties(), tokens)

			if tc.wantErr != nil {
				require.Error(t, err)
				assert.Nil(t, ticket)
				assert.ErrorIs(t, err, tc.wantErr)
				assert.True(t, strings.HasPrefix(err.Error(), "google: "), "error %q lacks google prefix", err.Error())
				return
			}
			require.NoError(t, err)
			require.NotNil(t, ticket)
			require.NotNil(t, ticket.Principal.FindFirst(claimspkg.NameIdentifier))
		})
	}
}

func TestGoogleCallbackCreateTicketFailureRoutesToRemoteFailure(t *testing.T) {
	t.Parallel()

	errVeto := errors.New("email domain rejected")

	cases := []struct {
		name                    string
		userInfoStatus          int
		veto                    bool
		wantCreatingTicketCalls int
		check                   func(t *testing.T, failure, err error)
	}{
		{
			name:                    "creating ticket veto",
			userInfoStatus:          http.StatusOK,
			veto:                    true,
			wantCreatingTicketCalls: 1,
			check: func(t *testing.T, failure, err error) {
				assert.ErrorIs(t, failure, errVeto)
				assert.ErrorIs(t, err, errVeto)
			},
		},
		{
			name:                    "user information failure",
			userInfoStatus:          http.StatusInternalServerError,
			wantCreatingTicketCalls: 0,
			check: func(t *testing.T, failure, err error) {
				assert.EqualError(t, failure, "google: retrieving user information failed with status 500")
				assert.Contains(t, err.Error(), "google: retrieving user information failed with status 500")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPost {
					_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer","expires_in":3600}`))
					return
				}
				w.WriteHeader(tc.userInfoStatus)
				_, _ = w.Write([]byte(`{"id":"u1","email":"u1@blocked.example"}`))
			}))
			defer mockGoogle.Close()

			var creatingTicketCalls, ticketReceivedCalls, remoteFailureCalls int
			var remoteFailure error
			var remoteProperties *auth.Properties
			opts := newTestOptions(func(o *google.Options) {
				o.SetBackchannelHttpHandler(mockTransport(mockGoogle.URL))
				evts := oauthcore.NewEvents[*google.Options]()
				evts.OnCreatingTicket = func(*oauthcore.CreatingTicketContext[*google.Options]) error {
					creatingTicketCalls++
					if tc.veto {
						return errVeto
					}
					return nil
				}
				evts.OnTicketReceived = func(*authevents.TicketReceivedContext[*google.Options]) error {
					ticketReceivedCalls++
					return nil
				}
				evts.OnRemoteFailure = func(ctx *authevents.RemoteFailureContext[*google.Options]) error {
					remoteFailureCalls++
					remoteFailure = ctx.Failure
					remoteProperties = ctx.Properties
					return nil
				}
				o.SetEvents(evts)
			})
			h := newTestHandler(opts)

			const correlationId = "corr-id"
			props := auth.NewProperties()
			props.Items[authcore.CorrelationProperty] = correlationId
			props.Items[authcore.RemoteLoginDeadlineProperty] = "4102444800"
			props.Items["custom-item"] = "custom-value"
			state, err := opts.StateDataFormat().Protect(props)
			require.NoError(t, err)

			query := url.Values{}
			query.Set("state", state)
			query.Set("code", "auth-code")
			req := httptest.NewRequest(http.MethodGet, "http://testhost"+opts.CallbackPath()+"?"+query.Encode(), nil)
			req.AddCookie(&http.Cookie{Name: opts.CorrelationCookie().Name() + correlationId, Value: authcore.CorrelationMarker})
			w := httptest.NewRecorder()
			require.NoError(t, h.Initialize(req, w, &auth.Scheme{Name: "Google", HandlerType: "GoogleHandler"}))

			handled, err := h.HandleRequest()
			require.Error(t, err)
			assert.False(t, handled)
			assert.True(t, strings.HasPrefix(err.Error(), "An error was encountered while handling the remote login."), "unexpected error %q", err)
			assert.NotContains(t, err.Error(), "Invalid return state")
			assert.False(t, errors.Is(err, wicket.InvalidOperationException), "error %q must not match InvalidOperationException", err)

			assert.Equal(t, tc.wantCreatingTicketCalls, creatingTicketCalls)
			assert.Zero(t, ticketReceivedCalls, "OnTicketReceived must not fire when CreateTicket fails")
			require.Equal(t, 1, remoteFailureCalls, "OnRemoteFailure must be invoked once")
			require.Error(t, remoteFailure)
			assert.NotContains(t, remoteFailure.Error(), "Invalid return state")
			assert.False(t, errors.Is(remoteFailure, wicket.InvalidOperationException))
			tc.check(t, remoteFailure, err)

			require.NotNil(t, remoteProperties, "RemoteFailureContext.Properties must carry the callback properties")
			assert.Equal(t, "custom-value", remoteProperties.Items["custom-item"])
		})
	}
}

// TestGoogleOptionsValidateDefaultCallbackPath checks that the default
// CallbackPath satisfies the auth/core shape rules (DW-528).
func TestGoogleOptionsValidateDefaultCallbackPath(t *testing.T) {
	t.Parallel()

	opts := google.NewOptions()
	opts.SetClientId("id")
	opts.SetClientSecret("secret")
	require.NoError(t, opts.Validate())
}
