// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	claimspkg "github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// capturingUserValidator resolves every hint to a fixed subject and records
// the context it received.
type capturingUserValidator struct {
	captured *validators_models.BackchannelAuthenticationUserValidationContext
	subject  string
}

func (v *capturingUserValidator) Validate(ctx context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	v.captured = validation
	validation.Subject = claimspkg.NewClaimsPrincipal(
		claimspkg.WithClaimsPrincipalIdentity(
			claimspkg.NewClaimsIdentity(
				claimspkg.WithAuthenticationType("test"),
				claimspkg.WithClaims([]*claimspkg.Claim{
					claimspkg.NewClaim(claimspkg.WithClaimType("sub"), claimspkg.WithClaimValue(v.subject)),
				}),
			),
		),
	)
	return nil
}

// newCibaPipeline starts a pipeline with client1; each configure hook runs
// on the pipeline after client1 is added and before it is initialized.
func newCibaPipeline(t testing.TB, userValidator *capturingUserValidator, configure ...func(*integration_common.WicketPipeline)) *integration_common.WicketPipeline {
	pipeline := integration_common.NewWicketPipeline()
	pipeline.BackchannelAuthenticationUserValidator = userValidator

	client1 := storage_models.NewClient()
	client1.ClientId = "client1"
	if err := client1.SetAllowedGrantTypes(wicket.GrantTypesBackchannelAuthentication); err != nil {
		panic(err)
	}
	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256("secret")
	client1.ClientSecrets = []*storage_models.Secret{secret}
	client1.AllowOfflineAccess = true
	client1.AllowedScopes = []string{"openid", "profile", "scope1"}

	pipeline.Clients = []*storage_models.Client{client1}

	user := test.NewTestUser()
	user.SubjectId = "123"
	user.Username = "bob"
	user.Password = "bob"
	pipeline.Users = append(pipeline.Users, user)

	pipeline.IdentityScopes = append(pipeline.IdentityScopes,
		storage_models.IdentityResourcesOpenId(),
		storage_models.IdentityResourcesProfile(),
	)

	apiScope := storage_models.NewApiScope()
	apiScope.Name = "scope1"
	pipeline.ApiScopes = append(pipeline.ApiScopes, apiScope)

	for _, hook := range configure {
		hook(pipeline)
	}

	pipeline.Start(t)
	return pipeline
}

func TestBackchannelAuthenticationRejectsGet(t *testing.T) {
	a := require.New(t)

	pipeline := newCibaPipeline(t, &capturingUserValidator{subject: "123"})

	response, err := pipeline.BackChannelClient.Get(pipeline.TestServer.URL + integration_common.BackchannelAuthenticationEndpoint)

	a.NoError(err)
	a.Equal(http.StatusMethodNotAllowed, response.StatusCode)
	a.Equal(http.MethodPost, response.Header.Get("Allow"))
}

func TestBackchannelAuthenticationRejectsMalformedForm(t *testing.T) {
	a := require.New(t)

	pipeline := newCibaPipeline(t, &capturingUserValidator{subject: "123"})

	response, err := pipeline.BackChannelClient.Post(
		pipeline.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint,
		"application/x-www-form-urlencoded",
		strings.NewReader("invalid"),
	)

	a.NoError(err)
	a.Equal(http.StatusBadRequest, response.StatusCode)
}

func TestBackchannelAuthenticationPassesTheLoginHintToTheUserValidator(t *testing.T) {
	a := require.New(t)

	userValidator := &capturingUserValidator{subject: "123"}
	pipeline := newCibaPipeline(t, userValidator)

	body := url.Values{}
	body.Add("client_id", "client1")
	body.Add("client_secret", "secret")
	body.Add("scope", "openid profile scope1 offline_access")
	body.Add("login_hint", "this means bob")

	response, err := pipeline.BackChannelClient.PostForm(pipeline.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, body)

	a.NoError(err)
	a.Equal(http.StatusOK, response.StatusCode)
	a.NotNil(userValidator.captured)
	a.Equal("this means bob", userValidator.captured.LoginHint)
	a.NotNil(userValidator.captured.Client)
	a.Equal("client1", userValidator.captured.Client.ClientId)
}

// CIBA answers a client authentication failure as the revocation endpoint
// does: 401 with a challenge when the client tried the Authorization header,
// 400 otherwise, always invalid_client and never cached. A request naming no
// client at all is invalid_client too (RFC 6749 §5.2: "no client
// authentication included").
func TestBackchannelAuthenticationClientAuthenticationFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		authorization string
		basicId       string
		basicSecret   string
		form          url.Values
		wantStatus    int
		wantChallenge string
	}{
		"basic header with a wrong secret": {
			basicId: "client1", basicSecret: "wrong",
			wantStatus: http.StatusUnauthorized, wantChallenge: `Basic realm="wicket"`,
		},
		"non-basic authorization scheme": {
			authorization: "Bearer x",
			wantStatus:    http.StatusUnauthorized, wantChallenge: "Bearer",
		},
		"body credentials with a wrong secret": {
			form:       url.Values{"client_id": {"client1"}, "client_secret": {"wrong"}},
			wantStatus: http.StatusBadRequest,
		},
		"no client in the request": {
			wantStatus: http.StatusBadRequest,
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := require.New(t)
			pipeline := newCibaPipeline(t, &capturingUserValidator{subject: "123"})

			form := url.Values{"scope": {"openid"}, "login_hint": {"bob"}}
			for key, values := range tc.form {
				form[key] = values
			}
			request, err := http.NewRequest(http.MethodPost, pipeline.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, strings.NewReader(form.Encode()))
			a.NoError(err)
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basicId != "" {
				request.SetBasicAuth(tc.basicId, tc.basicSecret)
			}
			if tc.authorization != "" {
				request.Header.Set("Authorization", tc.authorization)
			}

			response, err := pipeline.BackChannelClient.Do(request)
			a.NoError(err)
			body, err := io.ReadAll(response.Body)
			a.NoError(err)
			_ = response.Body.Close()

			a.Equal(tc.wantStatus, response.StatusCode)
			a.Equal(tc.wantChallenge, response.Header.Get("WWW-Authenticate"))
			_, hasChallenge := response.Header["Www-Authenticate"]
			a.Equal(tc.wantChallenge != "", hasChallenge)
			a.Contains(strings.Join(response.Header.Values("Cache-Control"), ","), "no-store")
			a.JSONEq(`{"error":"invalid_client"}`, string(body))
		})
	}
}
