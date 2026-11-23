// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/stretchr/testify/require"
)

// DW-426: every authorization response sent to the client's redirect URI,
// error or success, carries the RFC 9207 iss parameter while
// EmitIssuerIdentificationResponseParameter is on, and none does while it is
// off, in query, fragment and form_post response modes alike.

const (
	issImplicitClient        = "iss.implicit"
	issImplicitConsentClient = "iss.implicit.consent"
	issCodeClient            = "iss.code"
	issCodeConsentClient     = "iss.code.consent"
	issHybridClient          = "iss.hybrid"
	issState                 = "iss_state"
)

func issRedirectUri(clientId string) string { return "https://" + clientId + "/callback" }

func newIssuerIdentificationPipeline(t *testing.T, emit bool) *integration_common.WicketPipeline {
	t.Helper()
	p := integration_common.NewWicketPipeline()

	newClient := func(clientId string, grantTypes []string, requireConsent bool) *storage_models.Client {
		client := storage_models.NewClient()
		client.ClientId = clientId
		require.NoError(t, client.SetAllowedGrantTypes(grantTypes))
		client.RequireConsent = requireConsent
		client.RequirePkce = false
		client.RequireClientSecret = false
		client.AllowedScopes = []string{"openid", "profile"}
		client.RedirectUris = []string{issRedirectUri(clientId)}
		client.AllowAccessTokensViaBrowser = true
		return client
	}
	p.Clients = []*storage_models.Client{
		newClient(issImplicitClient, wicket.GrantTypesImplicit, false),
		newClient(issImplicitConsentClient, wicket.GrantTypesImplicit, true),
		newClient(issCodeClient, wicket.GrantTypesCode, false),
		newClient(issCodeConsentClient, wicket.GrantTypesCode, true),
		newClient(issHybridClient, wicket.GrantTypesHybrid, false),
	}

	user := test.NewTestUser()
	user.SubjectId = "bob"
	user.Username = "bob"
	p.Users = append(p.Users, user)
	p.IdentityScopes = append(p.IdentityScopes,
		storage_models.IdentityResourcesOpenId(),
		storage_models.IdentityResourcesProfile(),
	)

	godi.GetRequired[*config_options.WicketOptions](p.Root).EmitIssuerIdentificationResponseParameter = emit
	p.Initialize()
	t.Cleanup(p.TestServer.Close)
	return p
}

// issMode is one way a response reaches the client: the client it is sent to,
// the response type it asks for and the response mode it is delivered in.
type issMode struct {
	client       string
	consent      string // the client of the same kind requiring consent
	responseType string
	responseMode string // empty for the response type's default
	delivery     string // query, fragment or form_post
}

var (
	issFragment = issMode{client: issImplicitClient, consent: issImplicitConsentClient, responseType: "id_token token", delivery: wicket.ResponseModesFragment}
	issQuery    = issMode{client: issCodeClient, consent: issCodeConsentClient, responseType: "code", delivery: wicket.ResponseModesQuery}
	issFormPost = issMode{client: issImplicitClient, consent: issImplicitConsentClient, responseType: "id_token token", responseMode: wicket.ResponseModesFormPost, delivery: wicket.ResponseModesFormPost}
)

func (m issMode) authorizeUrl(t *testing.T, p *integration_common.WicketPipeline, clientId string, extra url.Values) string {
	t.Helper()
	u, err := p.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
		ClientId:     clientId,
		ResponseType: m.responseType,
		Scope:        "openid profile",
		RedirectUri:  issRedirectUri(clientId),
		State:        issState,
		Nonce:        "iss_nonce",
		ResponseMode: m.responseMode,
		Extra:        extra,
	})
	require.NoError(t, err)
	return u.String()
}

// browseToClient follows the redirects that stay on the server, the
// interaction pages included, and returns the response that answers the
// client: a redirect off the server or a form_post page.
func browseToClient(t *testing.T, p *integration_common.WicketPipeline, start string) *http.Response {
	t.Helper()
	p.BrowserClient.AllowAutoRedirect = false
	target := start
	for range 10 {
		response, err := p.BrowserClient.Get(target)
		require.NoError(t, err)
		if response.StatusCode != http.StatusFound && response.StatusCode != http.StatusSeeOther {
			return response
		}
		location := response.Header.Get("Location")
		switch {
		case strings.HasPrefix(location, "/"):
			target = p.TestServer.URL + location
		case strings.HasPrefix(location, p.TestServer.URL):
			target = location
		default:
			return response
		}
		require.False(t, strings.HasPrefix(target, p.TestServer.URL+integration_common.ErrorPage), "redirected to the error page: %s", target)
	}
	t.Fatalf("too many redirects from %s", start)
	return nil
}

var formPostInput = regexp.MustCompile(`<input type='hidden' name='([^']*)' value='([^']*)' />`)

// clientParameters returns the authorization response parameters response
// delivers to redirectUri in the mode's delivery.
func clientParameters(t *testing.T, response *http.Response, mode issMode, redirectUri string) url.Values {
	t.Helper()
	if mode.delivery == wicket.ResponseModesFormPost {
		require.Equal(t, http.StatusOK, response.StatusCode)
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		page := string(body)
		require.Contains(t, page, "action='"+redirectUri+"'")
		values := url.Values{}
		for _, match := range formPostInput.FindAllStringSubmatch(page, -1) {
			values.Set(match[1], html.UnescapeString(match[2]))
		}
		return values
	}
	location := response.Header.Get("Location")
	require.True(t, strings.HasPrefix(location, redirectUri), "redirected to %q, want %q", location, redirectUri)
	u, err := url.Parse(location)
	require.NoError(t, err)
	if mode.delivery == wicket.ResponseModesQuery {
		return u.Query()
	}
	values, err := url.ParseQuery(u.Fragment)
	require.NoError(t, err)
	return values
}

func TestAuthorize_redirect_responses_carry_issuer_per_switch(t *testing.T) {
	type scenario struct {
		modes []issMode
		// run drives the flow and returns the client the response answers
		// and the response.
		run       func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response)
		wantError string
	}
	allModes := []issMode{issFragment, issQuery, issFormPost}

	scenarios := map[string]scenario{
		"authenticated login cancel": {
			modes: allModes,
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				require.NoError(t, p.Login("bob"))
				p.LoginDenied = true
				response := browseToClient(t, p, mode.authorizeUrl(t, p, mode.client, url.Values{"prompt": {"login"}}))
				require.True(t, p.LoginWasCalled)
				require.False(t, p.LoginDenied)
				return mode.client, response
			},
			wantError: "access_denied",
		},
		"anonymous login cancel": {
			modes: allModes,
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				p.LoginDenied = true
				response := browseToClient(t, p, mode.authorizeUrl(t, p, mode.client, nil))
				require.True(t, p.LoginWasCalled)
				require.False(t, p.LoginDenied)
				return mode.client, response
			},
			wantError: "access_denied",
		},
		"consent denied": {
			modes: allModes,
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				require.NoError(t, p.Login("bob"))
				p.ConsentDenied = true
				response := browseToClient(t, p, mode.authorizeUrl(t, p, mode.consent, nil))
				require.True(t, p.ConsentWasCalled)
				require.False(t, p.ConsentDenied)
				return mode.consent, response
			},
			wantError: "access_denied",
		},
		"prompt none anonymous": {
			modes: allModes,
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				return mode.client, browseToClient(t, p, mode.authorizeUrl(t, p, mode.client, url.Values{"prompt": {"none"}}))
			},
			wantError: "login_required",
		},
		"prompt none consent required": {
			modes: allModes,
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				require.NoError(t, p.Login("bob"))
				return mode.consent, browseToClient(t, p, mode.authorizeUrl(t, p, mode.consent, url.Values{"prompt": {"none"}}))
			},
			wantError: "consent_required",
		},
		"implicit success": {
			modes: []issMode{
				issFragment,
				issFormPost,
				{client: issImplicitClient, responseType: "id_token", delivery: wicket.ResponseModesFragment},
			},
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				require.NoError(t, p.Login("bob"))
				return mode.client, browseToClient(t, p, mode.authorizeUrl(t, p, mode.client, nil))
			},
		},
		"hybrid success": {
			modes: []issMode{
				{client: issHybridClient, responseType: "code id_token", delivery: wicket.ResponseModesFragment},
				{client: issHybridClient, responseType: "code id_token", responseMode: wicket.ResponseModesFormPost, delivery: wicket.ResponseModesFormPost},
				{client: issHybridClient, responseType: "code token", delivery: wicket.ResponseModesFragment},
				{client: issHybridClient, responseType: "code id_token token", delivery: wicket.ResponseModesFragment},
			},
			run: func(t *testing.T, p *integration_common.WicketPipeline, mode issMode) (string, *http.Response) {
				require.NoError(t, p.Login("bob"))
				return mode.client, browseToClient(t, p, mode.authorizeUrl(t, p, mode.client, nil))
			},
		},
	}

	for name, sc := range scenarios {
		for _, mode := range sc.modes {
			for _, emit := range []bool{true, false} {
				label := name + "/" + strings.ReplaceAll(mode.responseType, " ", "_") + "/" + mode.delivery + "/iss_on"
				if !emit {
					label = strings.TrimSuffix(label, "iss_on") + "iss_off"
				}
				t.Run(label, func(t *testing.T) {
					a := require.New(t)
					p := newIssuerIdentificationPipeline(t, emit)

					clientId, response := sc.run(t, p, mode)
					values := clientParameters(t, response, mode, issRedirectUri(clientId))

					a.Equal(issState, values.Get("state"))
					a.Equal(sc.wantError, values.Get("error"))
					if sc.wantError == "" {
						// the response type words name what the response delivers
						words := strings.Fields(mode.responseType)
						a.Equal(slices.Contains(words, "id_token"), values.Get("id_token") != "", "id_token in %v", values)
						a.Equal(slices.Contains(words, "token"), values.Get("access_token") != "", "access_token in %v", values)
						a.Equal(slices.Contains(words, "code"), values.Get("code") != "", "code in %v", values)
					}
					if emit {
						a.Equal(p.TestServer.URL, values.Get("iss"), "response parameters %v", values)
					} else {
						a.NotContains(values, "iss", "iss emitted while the switch is off: %v", values)
					}
				})
			}
		}
	}
}
