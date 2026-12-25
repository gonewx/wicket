// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// loginHintUsers takes the login hint of a backchannel request as the user.
type loginHintUsers struct{}

func (loginHintUsers) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	if validation.LoginHint == "" {
		return wicket.BackchannelAuthenticationErrorsUnknownUserId
	}
	validation.Subject = claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{
			claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(validation.LoginHint)),
		}))))
	return nil
}

// TestHighSecurityProfileFutureTimestamps presents JWTs whose iat and nbf lie
// ahead of the server's clock. FAPI 2.0 Security Profile section 5.3.2.1 wants
// up to 10 seconds accepted and more than 60 seconds refused.
func TestHighSecurityProfileFutureTimestamps(t *testing.T) {
	t.Parallel()
	const (
		assertion     = "assertion"
		proof         = "proof"
		nonce         = "nonce"
		requestObject = "request object"
		backchannel   = "backchannel request object"
	)
	every := []string{assertion, proof, nonce, requestObject, backchannel}
	jwtBearer := []string{assertion, proof, nonce}
	for name, tc := range map[string]struct {
		profileOff bool
		assertion  time.Duration
		proof      time.Duration
		request    time.Duration
		// accepted lists what passes at each number of seconds ahead.
		accepted map[int][]string
	}{
		"defaults": {
			accepted: map[int][]string{8: every, 55: jwtBearer, 70: nil},
		},
		"wide": {
			assertion: 10 * time.Minute, proof: 10 * time.Minute, request: 5 * time.Minute,
			accepted: map[int][]string{8: every, 55: every, 70: nil},
		},
		"narrow": {
			assertion: time.Second, proof: time.Second, request: 20 * time.Second,
			accepted: map[int][]string{8: every, 55: nil, 70: nil},
		},
		"defaults without the profile": {
			profileOff: true,
			accepted:   map[int][]string{8: jwtBearer, 55: jwtBearer, 70: nil},
		},
		"wide without the profile": {
			profileOff: true, assertion: 10 * time.Minute, proof: 10 * time.Minute, request: 5 * time.Minute,
			accepted: map[int][]string{8: every, 55: every, 70: every},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requestKey := newKey(t)
			nonceKeys, err := dpop.NewStaticNonceKeys(dpop.NonceKey{Id: "n1", Secret: []byte("a-nonce-secret-of-at-least-32-bytes!")})
			if err != nil {
				t.Fatal(err)
			}
			s := newScene(t, sceneOptions{
				profileOff: tc.profileOff,
				clients: func(assertionKey ecKey) []*storage_models.Client {
					client := compliantClient(fapiClient, assertionKey)
					client.AllowedScopes = append(client.AllowedScopes, "api")
					client.ClientSecrets = append(client.ClientSecrets, jsonWebKeySecret(t, requestKey.jwk(), "ro"))
					client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
					if err := client.SetAllowedGrantTypes([]string{wicket.GrantTypeAuthorizationCode, wicket.GrantTypeClientCredentials, wicket.GrantTypeBackchannelAuthentication}); err != nil {
						t.Fatal(err)
					}
					return []*storage_models.Client{client}
				},
				configure: func(p *integration_common.WicketPipeline) {
					p.BackchannelAuthenticationUserValidator = loginHintUsers{}
					scope := storage_models.NewApiScope()
					scope.Name = "api"
					p.ApiScopes = append(p.ApiScopes, scope)
					cfg := p.Root.ServerConfig()
					cfg.RequireAsymmetricRequestObjects()
					cfg.EnablePrivateKeyJwt(clientassertion.Options{ClockSkew: tc.assertion})
					cfg.SetDPoPNonceKeys(nonceKeys)
					cfg.EnableDPoP(dpop.Options{ClockSkew: tc.proof, RequireNonce: true})
					godi.GetRequired[*config_options.WicketOptions](p.Root).JwtRequestClockSkew = tc.request
				},
			})
			sealer := dpop.NewNonceSealer(nonceKeys, dpop.Options{})

			assertionAt := func(at time.Time) url.Values {
				values := s.authenticate(fapiClient, url.Values{"grant_type": {wicket.GrantTypeClientCredentials}, "scope": {"api"}})
				values.Set("client_assertion", s.assertionKey.sign(t,
					map[string]any{"alg": "ES256", "kid": "k1", "typ": "client-authentication+jwt"},
					map[string]any{
						"iss": fapiClient, "sub": fapiClient, "aud": s.issuer, "jti": nextId("assertion"),
						"iat": at.Unix(), "nbf": at.Unix(), "exp": at.Add(time.Minute).Unix(),
					}))
				return values
			}
			proofAt := func(at, nonceAt time.Time) http.Header {
				value, err := sealer.Issue("authorization-server "+s.issuer, nonceAt)
				if err != nil {
					t.Fatal(err)
				}
				return http.Header{wicket.DPoPHeaderName: {s.proofKey.sign(t,
					map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": s.proofKey.jwk()},
					map[string]any{
						"jti": nextId("proof"), "htm": http.MethodPost, "htu": s.pipeline.TestServer.URL + integration_common.TokenEndpoint,
						"iat": at.Unix(), "nonce": value,
					})}}
			}
			signedRequest := func(at time.Time, more map[string]any) string {
				claims := map[string]any{"iss": fapiClient, "aud": s.issuer, "jti": nextId("request"), "iat": at.Unix(), "nbf": at.Unix(), "exp": at.Add(time.Minute).Unix()}
				for name, value := range more {
					claims[name] = value
				}
				return requestKey.sign(t, map[string]any{"alg": "ES256", "kid": "ro", "typ": "oauth-authz-req+jwt"}, claims)
			}
			now := time.Now
			// send answers the reply, the status of a success and the error of
			// a refusal.
			send := map[string]func(ahead time.Duration) (reply, int, string){
				assertion: func(ahead time.Duration) (reply, int, string) {
					return s.post(integration_common.TokenEndpoint, assertionAt(now().Add(ahead)), proofAt(now(), now())), http.StatusOK, "invalid_client"
				},
				proof: func(ahead time.Duration) (reply, int, string) {
					return s.post(integration_common.TokenEndpoint, assertionAt(now()), proofAt(now().Add(ahead), now())), http.StatusOK, "invalid_dpop_proof"
				},
				nonce: func(ahead time.Duration) (reply, int, string) {
					return s.post(integration_common.TokenEndpoint, assertionAt(now()), proofAt(now(), now().Add(ahead))), http.StatusOK, "use_dpop_nonce"
				},
				requestObject: func(ahead time.Duration) (reply, int, string) {
					request := signedRequest(now().Add(ahead), map[string]any{
						"client_id": fapiClient, "response_type": "code", "scope": "openid", "redirect_uri": redirectUriOf(fapiClient),
						"code_challenge": codeChallenge(), "code_challenge_method": "S256",
					})
					return s.push(s.authenticate(fapiClient, url.Values{wicket.AuthorizeRequestRequest: {request}})), http.StatusCreated, "invalid_request_object"
				},
				backchannel: func(ahead time.Duration) (reply, int, string) {
					request := signedRequest(now().Add(ahead), map[string]any{"scope": "openid", "login_hint": "bob"})
					return s.post(integration_common.BackchannelAuthenticationEndpoint, s.authenticate(fapiClient, url.Values{"request": {request}}), nil), http.StatusOK, "invalid_request"
				},
			}
			for seconds, accepted := range tc.accepted {
				for _, kind := range every {
					r, success, refusal := send[kind](time.Duration(seconds) * time.Second)
					if slices.Contains(accepted, kind) {
						if r.status != success {
							t.Errorf("%s %d seconds ahead: status %d body %v, want %d", kind, seconds, r.status, r.body, success)
						}
						continue
					}
					if r.status == success || r.field("error") != refusal {
						t.Errorf("%s %d seconds ahead: status %d body %v, want %s", kind, seconds, r.status, r.body, refusal)
					}
				}
			}
		})
	}
}
