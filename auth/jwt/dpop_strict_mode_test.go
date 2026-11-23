// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	svcimpl "github.com/gonewx/wicket/services/impl"
)

// countingValidator delegates to the built-in validator and counts the
// tokens it was asked to validate.
type countingValidator struct {
	inner     jwt.SecurityTokenValidator
	validated *atomic.Int64
}

func (v countingValidator) CanReadToken(token string) bool { return v.inner.CanReadToken(token) }

func (v countingValidator) ValidateToken(token string, parameters *jwt.TokenValidationParameters) (*claims.ClaimsPrincipal, jwt.SecurityToken, error) {
	v.validated.Add(1)
	return v.inner.ValidateToken(token, parameters)
}

// countValidations replaces the validators with a counting built-in one.
func countValidations(validated *atomic.Int64) func(*jwt.Options) {
	return func(o *jwt.Options) {
		o.SecurityTokenValidators = []jwt.SecurityTokenValidator{countingValidator{inner: jwt.NewSecurityTokenHandler(), validated: validated}}
	}
}

// DW-75: with RequireDPoP a token presented as a bearer token is refused
// before it is validated, whatever it is, and the no token challenge offers
// the DPoP scheme alone.
func TestDPoPValidationRequireDPoP(t *testing.T) {
	t.Parallel()

	t.Run("no token", func(t *testing.T) {
		t.Parallel()
		cases := map[string]string{
			"no authorization": "",
			"another scheme":   "Basic dXNlcjpwYXNz",
		}
		for name, authorization := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				s := newDPoPScene(t, sceneConfig{requireDPoP: true})
				got := s.get(t, authorization)
				requireChallenge(t, got, http.StatusUnauthorized, challengeNoToken)
				require.Empty(t, got.nonce)
				require.NoError(t, s.lastFailure())
			})
		}
	})

	bearerCases := map[string]struct {
		authorization func(t *testing.T, s *dpopScene) (string, []string)
	}{
		"valid unbound bearer token": {
			authorization: func(t *testing.T, s *dpopScene) (string, []string) {
				return "Bearer " + s.token(t, nil), nil
			},
		},
		"bound bearer token": {
			authorization: func(t *testing.T, s *dpopScene) (string, []string) {
				return "Bearer " + s.token(t, s.bound()), nil
			},
		},
		"bound bearer token with a matching proof": {
			authorization: func(t *testing.T, s *dpopScene) (string, []string) {
				token := s.token(t, s.bound())
				return "Bearer " + token, []string{s.proof(t, s.proofKey, token, nil)}
			},
		},
		"bearer token with a wrong signature": {
			authorization: func(t *testing.T, s *dpopScene) (string, []string) {
				return "Bearer " + s.tokenWith(t, newSigningKey(t, strings.Repeat("e", 128), testKid), nil, s.clock.Now().Add(-1)), nil
			},
		},
		"lower case bearer scheme": {
			authorization: func(t *testing.T, s *dpopScene) (string, []string) {
				return "bearer " + s.token(t, nil), nil
			},
		},
	}
	for name, tc := range bearerCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var validated atomic.Int64
			s := newDPoPScene(t, sceneConfig{requireDPoP: true, configure: countValidations(&validated)})
			authorization, proofs := tc.authorization(t, s)
			got := s.get(t, authorization, proofs...)
			requireChallenge(t, got, http.StatusUnauthorized, challengeInvalidToken)
			require.Empty(t, got.nonce)
			require.ErrorIs(t, s.lastFailure(), jwt.ErrDPoPRequired)
			require.Zero(t, validated.Load(), "the token must not be validated")
			require.Zero(t, s.registry.count())
			require.NotContains(t, s.logs.String(), authorization[strings.Index(authorization, " ")+1:], "no log may carry the token")
			require.Contains(t, s.logs.String(), "token not presented with the DPoP scheme")
		})
	}

	t.Run("event token", func(t *testing.T) {
		t.Parallel()
		var validated atomic.Int64
		var token string
		s := newDPoPScene(t, sceneConfig{requireDPoP: true, configure: func(o *jwt.Options) {
			countValidations(&validated)(o)
			events := jwt.NewEvents()
			events.OnMessageReceived = func(ctx *jwt.MessageReceivedContext) error {
				ctx.Token = token
				return nil
			}
			o.SetEvents(events)
		}})
		token = s.token(t, s.bound())
		got := s.get(t, "DPoP "+token, s.proof(t, s.proofKey, token, nil))
		requireChallenge(t, got, http.StatusUnauthorized, challengeInvalidToken)
		require.ErrorIs(t, s.lastFailure(), jwt.ErrDPoPRequired)
		require.Zero(t, validated.Load(), "the token must not be validated")
		require.Zero(t, s.registry.count(), "no proof may be registered")
	})

	t.Run("unbound token with the DPoP scheme", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{requireDPoP: true})
		token := s.token(t, nil)
		got := s.get(t, "DPoP "+token, s.proof(t, s.proofKey, token, nil))
		requireChallenge(t, got, http.StatusUnauthorized, challengeInvalidToken)
		require.ErrorIs(t, s.lastFailure(), jwt.ErrDPoPTokenBinding)
		require.Zero(t, s.registry.count())
	})

	t.Run("bound token with a matching proof", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{requireDPoP: true})
		token := s.token(t, s.bound())
		require.Equal(t, http.StatusOK, s.get(t, "DPoP "+token, s.proof(t, s.proofKey, token, nil)).status)
		require.Equal(t, 1, s.registry.count())
	})

	t.Run("nonce mode", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{requireNonce: true, requireDPoP: true})
		token := s.token(t, s.bound())
		first := s.get(t, "DPoP "+token, s.proof(t, s.proofKey, token, nil))
		requireChallenge(t, first, http.StatusUnauthorized, challengeUseNonce)
		require.Len(t, first.nonce, 1)
		second := s.get(t, "DPoP "+token, s.proof(t, s.proofKey, token, map[string]any{"nonce": first.nonce[0]}))
		require.Equal(t, http.StatusOK, second.status)
	})
}

// DW-323: with DPoP validation off, RejectDPoPBoundBearerTokens refuses a
// bearer token bound to a DPoP proof key, or whose confirmation cannot be
// read, with the bearer invalid_token challenge userinfo sends.
func TestRejectDPoPBoundBearerTokens(t *testing.T) {
	t.Parallel()
	rejecting := func(o *jwt.Options) { o.RejectDPoPBoundBearerTokens = true }

	refused := map[string]struct {
		configure func(*jwt.Options)
		token     func(t *testing.T, s *dpopScene) string
	}{
		"bound token": {
			token: func(t *testing.T, s *dpopScene) string { return s.token(t, s.bound()) },
		},
		"bound to certificate and proof key": {
			token: func(t *testing.T, s *dpopScene) string {
				return s.token(t, map[string]any{"jkt": s.proofKey.thumbprint, "x5t#S256": "certificate-thumbprint"})
			},
		},
		"cnf a string": {
			token: func(t *testing.T, s *dpopScene) string { return s.token(t, "not-an-object") },
		},
		"numeric jkt": {
			token: func(t *testing.T, s *dpopScene) string { return s.token(t, map[string]any{"jkt": 12}) },
		},
		"empty jkt": {
			token: func(t *testing.T, s *dpopScene) string { return s.token(t, map[string]any{"jkt": ""}) },
		},
		"custom validator token": {
			configure: func(o *jwt.Options) { o.SecurityTokenValidators = []jwt.SecurityTokenValidator{foreignValidator{}} },
			token:     func(*testing.T, *dpopScene) string { return "opaque-token" },
		},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newDPoPScene(t, sceneConfig{off: true, configure: func(o *jwt.Options) {
				rejecting(o)
				if tc.configure != nil {
					tc.configure(o)
				}
			}})
			token := tc.token(t, s)
			got := s.get(t, "Bearer "+token)
			requireBearerChallenge(t, got, "")
			require.Empty(t, got.nonce)
			require.ErrorIs(t, s.lastFailure(), jwt.ErrDPoPTokenBinding)
			require.NotContains(t, s.logs.String(), token)
		})
	}

	t.Run("unbound tokens pass", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{off: true, configure: rejecting})
		require.Equal(t, http.StatusOK, s.get(t, "Bearer "+s.token(t, nil)).status)
		require.Equal(t, http.StatusOK, s.get(t, "Bearer "+s.token(t, map[string]any{"x5t#S256": "abc"})).status)
	})

	t.Run("certificate binding is still checked", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{off: true, configure: func(o *jwt.Options) {
			rejecting(o)
			o.CertificateBindingSource = fixedCertificates(nil)
		}})
		got := s.get(t, "Bearer "+s.token(t, map[string]any{"x5t#S256": "abc"}))
		require.Equal(t, http.StatusUnauthorized, got.status)
		require.Empty(t, got.challenge)
		require.False(t, errors.Is(s.lastFailure(), jwt.ErrDPoPTokenBinding))
	})

	bare := map[string]func(t *testing.T, s *dpopScene) string{
		"no token":      func(*testing.T, *dpopScene) string { return "" },
		"invalid token": func(t *testing.T, s *dpopScene) string { return "Bearer not-a-jwt" },
		"expired bound token": func(t *testing.T, s *dpopScene) string {
			return "Bearer " + s.tokenWith(t, s.tokenKey, s.bound(), s.clock.Now().Add(-1))
		},
		"DPoP scheme is not read": func(t *testing.T, s *dpopScene) string { return "DPoP " + s.token(t, s.bound()) },
	}
	for name, authorization := range bare {
		t.Run("bare 401 for "+name, func(t *testing.T) {
			t.Parallel()
			s := newDPoPScene(t, sceneConfig{off: true, configure: rejecting})
			got := s.get(t, authorization(t, s))
			require.Equal(t, http.StatusUnauthorized, got.status)
			require.Empty(t, got.challenge)
			require.Empty(t, got.cacheControls)
			require.Empty(t, got.body)
		})
	}

	t.Run("off by default", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{off: true})
		require.Equal(t, http.StatusOK, s.get(t, "Bearer "+s.token(t, s.bound())).status)
		require.Equal(t, http.StatusOK, s.get(t, "Bearer "+s.token(t, "not-an-object")).status)
	})

	t.Run("no effect while DPoP validation is on", func(t *testing.T) {
		t.Parallel()
		s := newDPoPScene(t, sceneConfig{configure: rejecting})
		requireChallenge(t, s.get(t, "Bearer "+s.token(t, s.bound())), http.StatusUnauthorized, challengeInvalidToken)
		require.Equal(t, http.StatusOK, s.get(t, "Bearer "+s.token(t, nil)).status)
		requireBearerChallenge(t, s.get(t, ""), challengeNoToken)
	})
}

// With DPoP validation off the challenge authenticates only while
// RejectDPoPBoundBearerTokens is set, so a host that challenges without
// authenticating first sees no extra events when it is not.
func TestBearerChallengeAuthenticatesOnlyWhenRejecting(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		rejecting bool
		eventErr  error
		received  int64
	}{
		"option unset": {received: 0},
		"option set":   {rejecting: true, received: 1},
		"option set and the event fails": {
			rejecting: true, eventErr: errors.New("message refused by the application"), received: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var received atomic.Int64
			opts := newTestOptions(t, keySet(t, newSigningKey(t, strings.Repeat("d", 128), testKid)), nil)
			opts.RejectDPoPBoundBearerTokens = tc.rejecting
			events := jwt.NewEvents()
			events.OnMessageReceived = func(*jwt.MessageReceivedContext) error {
				received.Add(1)
				return tc.eventErr
			}
			opts.SetEvents(events)

			// No default scheme: the middleware does not authenticate, the
			// endpoint only challenges.
			schemes := core.NewSchemeProvider(auth.NewOptions())
			require.NoError(t, schemes.AddScheme(auth.NewScheme(jwt.AuthenticationScheme, "handler")))
			provider := newKeyedProvider()
			monitor := staticOptionsMonitor{opts: opts}
			provider.factories[jwt.AuthenticationScheme] = func() auth.Handler {
				return jwt.NewHandler(monitor, discardLogger(), svcimpl.SystemClock{})
			}
			handlers := core.NewHandlerProvider(schemes, provider)
			provider.services[reflect.TypeFor[auth.HandlerProvider]()] = auth.HandlerProvider(handlers)

			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Authorization", "Bearer not-a-jwt")
			request = request.WithContext(hosting.ContextWithScope(request.Context(), provider))
			response := httptest.NewRecorder()
			require.NoError(t, core.NewService(schemes, handlers).Challenge(request, response, jwt.AuthenticationScheme, nil))

			require.Equal(t, http.StatusUnauthorized, response.Code)
			require.Empty(t, response.Header().Values("WWW-Authenticate"))
			require.Empty(t, response.Header().Values("Cache-Control"))
			require.Empty(t, response.Header().Values("Pragma"))
			require.Equal(t, tc.received, received.Load())
		})
	}
}
