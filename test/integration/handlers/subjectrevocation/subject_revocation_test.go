// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package subjectrevocation

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// Revoking a user removes the user's grants of every kind for every client,
// or for the one client named, and nothing else.
func TestRevocationRemovesTheGrantsOfTheUserOnly(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{users: resolvedUsers{alice: principal([]string{alice}), bob: principal([]string{bob})}})
			aliceX := f.obtain(t, alice, clientX)
			aliceY := f.obtain(t, alice, clientY)
			bobX := f.obtain(t, bob, clientX)
			// Grants without a user.
			service := f.token(t, clientX, url.Values{"grant_type": {"client_credentials"}, "scope": {"api1"}}).get("access_token")
			require.True(t, f.active(t, service))
			pendingDevice, pendingUser := f.device(t, clientX)
			unnamed := f.request(t, clientX, "login_hint", "somebody")
			before := f.readRequest(t, unnamed)
			require.Nil(t, before.Subject)

			require.NoError(t, f.revoke(alice, client))

			f.requireRemoved(t, aliceX)
			if client == "" {
				f.requireRemoved(t, aliceY)
			} else {
				f.requireStored(t, aliceY)
			}
			f.requireStored(t, bobX)
			require.True(t, f.active(t, service), "the reference token issued without a user")
			_, err := f.devices.FindByDeviceCode(context.Background(), pendingDevice)
			require.NoError(t, err, "the device code nobody has approved")
			_, err = f.devices.FindByUserCode(context.Background(), pendingUser)
			require.NoError(t, err, "the user code nobody has approved")
			require.Equal(t, before, f.readRequest(t, unnamed), "the CIBA request without a user")
		})
	}
}

func TestRevokedUnredeemedCredentialsYieldNoTokens(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{})
			g := f.obtain(t, alice, clientX)

			require.NoError(t, f.revoke(alice, client))

			f.requireInvalidGrant(t, clientX, redeemCode(g.code))
			f.requireInvalidGrant(t, clientX, pollDevice(g.deviceCode))
			f.requireInvalidGrant(t, clientX, pollRequest(g.authReqId))
			refreshTokens, err := f.refresh.RemoveRefreshTokensBySubject(context.Background(), alice)
			require.NoError(t, err)
			require.Zero(t, refreshTokens, "a refused redemption stored a refresh token")
			referenceTokens, err := f.reference.RemoveReferenceTokensBySubject(context.Background(), alice)
			require.NoError(t, err)
			require.Zero(t, referenceTokens, "a refused redemption stored a reference token")
		})
	}
}

func TestRevokedRefreshTokensAreRefused(t *testing.T) {
	for usageName, usage := range map[string]wicket.TokenUsage{"one-time": wicket.TokenUsageOneTimeOnly, "reused": wicket.TokenUsageReUse} {
		for consumptionName, consumption := range consumptions {
			for scopeName, client := range revocations {
				t.Run(usageName+", "+consumptionName+", "+scopeName, func(t *testing.T) {
					f := newScene(t, setup{usage: usage, consumption: consumption})
					require.NoError(t, f.LoginWithPrincipal(principal([]string{alice})))
					first := f.token(t, clientX, redeemCode(f.code(t, clientX))).get("refresh_token")
					renewed := f.token(t, clientX, redeemRefresh(first)).get("refresh_token")

					require.NoError(t, f.revoke(alice, client))

					f.requireInvalidGrant(t, clientX, redeemRefresh(renewed))
					f.requireInvalidGrant(t, clientX, redeemRefresh(first))
					left, err := f.refresh.RemoveRefreshTokensBySubject(context.Background(), alice)
					require.NoError(t, err)
					require.Zero(t, left, "a refresh token marked consumed was left behind")
				})
			}
		}
	}
}

func TestRevokedReferenceTokensAreInactive(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{})
			g := f.obtain(t, alice, clientX)
			require.True(t, f.active(t, g.access))
			require.Equal(t, http.StatusOK, f.userinfo(t, g.access))

			require.NoError(t, f.revoke(alice, client))

			require.False(t, f.active(t, g.access))
			require.Equal(t, http.StatusUnauthorized, f.userinfo(t, g.access))
		})
	}
}

// The request leaves out offline_access, for which consent is always asked
// again, and is shown to succeed on the remembered consent beforehand.
func TestRevokedConsentIsAskedForAgain(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{})
			require.NoError(t, f.LoginWithPrincipal(principal([]string{alice})))
			f.code(t, clientX)
			silent := f.authorizeUrl(t, clientX, "openid api1", "none")
			before := f.follow(t, silent, nil)
			require.NotEmpty(t, before.Query().Get("code"), "the remembered consent answers the silent request: %s", before)

			require.NoError(t, f.revoke(alice, client))

			after := f.follow(t, silent, nil)
			require.Equal(t, "consent_required", after.Query().Get("error"), "authorization response: %s", after)
			require.Empty(t, after.Query().Get("code"))
		})
	}
}

// The root and a request scope hand out a service over the stores the server
// uses, those of the host included.
func TestTheResolvedServiceActsOnTheStoresOfTheServer(t *testing.T) {
	for name, fromScope := range map[string]bool{"from the root": false, "from a scope": true} {
		t.Run(name, func(t *testing.T) {
			codes, devices := storage_impl.NewAuthorizationCodeStore(), storage_memory.NewMemoryDeviceFlowStore()
			requests := storage_memory.NewMemoryBackchannelAuthenticationRequestStore()
			refresh, reference := storage_impl.NewRefreshTokenStore(), storage_impl.NewReferenceTokenStore()
			consents, persisted := storage_impl.NewUserConsentStore(), storage_memory.NewMemoryPersistedGrantStore()
			f := newScene(t, setup{configure: func(cfg *di.ServerConfig) {
				cfg.SetAuthorizationCodeStore(codes)
				cfg.SetDeviceFlowStore(devices)
				cfg.SetBackchannelAuthenticationRequestStore(requests)
				cfg.SetRefreshTokenStore(refresh)
				cfg.SetReferenceTokenStore(reference)
				cfg.SetHandleStorage(storage.HandleStorageHashed)
				cfg.SetUserConsentStore(consents)
				cfg.SetPersistedGrantStore(persisted)
			}})
			// The grants are read from the stores the host set.
			f.codes, f.devices, f.requests, f.refresh, f.reference, f.consents, f.persisted = codes, devices, requests, refresh, reference, consents, persisted
			f.hostStores = true
			g := f.obtain(t, alice, clientX)

			var service services.PersistedGrantService
			if fromScope {
				scope := f.Root.CreateScope()
				defer func() { _ = scope.Close() }()
				service = godi.GetRequired[services.PersistedGrantService](scope)
			} else {
				service = godi.GetRequired[services.PersistedGrantService](f.Root)
			}
			require.NoError(t, service.RemoveAllGrantsAsync(context.Background(), alice, "", ""))

			f.requireRemoved(t, g)
		})
	}
}

func TestAnInvalidScopeRevokesNothing(t *testing.T) {
	f := newScene(t, setup{})
	aliceX := f.obtain(t, alice, clientX)
	bobX := f.obtain(t, bob, clientX)
	service := godi.GetRequired[services.PersistedGrantService](f.Root)

	for name, scope := range map[string][3]string{
		"nothing":             {"", "", ""},
		"client only":         {"", clientX, ""},
		"session only":        {"", "", "session-1"},
		"subject and session": {alice, "", "session-1"},
	} {
		err := service.RemoveAllGrantsAsync(context.Background(), scope[0], scope[1], scope[2])
		require.ErrorIs(t, err, services.ErrInvalidRevocationScope, name)
	}

	f.requireStored(t, aliceX)
	f.requireStored(t, bobX)
}

// A JWT access token is validated without a store: the revocation does not
// reach it, and it stays valid until it expires.
func TestAnIssuedJwtAccessTokenStaysValid(t *testing.T) {
	f := newScene(t, setup{jwt: true})
	require.NoError(t, f.LoginWithPrincipal(principal([]string{alice})))
	issued := f.token(t, clientX, redeemCode(f.code(t, clientX)))
	access := issued.get("access_token")
	require.Equal(t, 2, strings.Count(access, "."), "a JWT: %s", access)

	require.NoError(t, f.revoke(alice, ""))

	f.requireInvalidGrant(t, clientX, redeemRefresh(issued.get("refresh_token")))
	require.True(t, f.active(t, access))
	require.Equal(t, http.StatusOK, f.userinfo(t, access))
}

// A user who signs in with several sub claims belongs to the first of them,
// for the refresh token and for the reference token alike.
func TestTokensOfAUserWithSeveralSubjectsAreRevoked(t *testing.T) {
	for userName, user := range map[string]struct {
		subject *claims.ClaimsPrincipal
	}{
		"the same subject in two identities": {principal([]string{alice}, []string{alice})},
		"two subjects":                       {principal([]string{alice, bob})},
	} {
		for scopeName, client := range revocations {
			t.Run(userName+", "+scopeName, func(t *testing.T) {
				f := newScene(t, setup{})
				require.NoError(t, f.LoginWithPrincipal(user.subject))
				// Without openid: no identity token is issued for several subjects.
				issued := f.token(t, clientX, redeemCode(f.codeFor(t, clientX, "api1 offline_access")))
				refresh, access := issued.get("refresh_token"), issued.get("access_token")
				stored, err := f.reference.GetReferenceToken(context.Background(), access)
				require.NoError(t, err)
				require.Empty(t, stored.SubjectId(), "the token carries several sub claims")

				require.NoError(t, f.revoke(bob, client))
				require.True(t, f.active(t, access), "revoking the second subject leaves the token")
				refresh = f.token(t, clientX, redeemRefresh(refresh)).get("refresh_token")

				require.NoError(t, f.revoke(alice, client))
				require.False(t, f.active(t, access))
				f.requireInvalidGrant(t, clientX, redeemRefresh(refresh))
			})
		}
	}
}

// A consent answer the user has submitted is held by the browser until the
// authorization callback reads it. The revocation cannot reach it: as long as
// the user is signed in the callback still issues a code. Once the sign-in has
// ended it does not.
func TestASubmittedConsentAnswerOutlivesTheRevocation(t *testing.T) {
	for name, signedOut := range map[string]bool{"signed in": false, "signed out": true} {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{})
			require.NoError(t, f.LoginWithPrincipal(principal([]string{alice})))
			callback := f.follow(t, f.authorizeUrl(t, clientX, "openid api1", ""), func(path string) bool {
				return strings.HasSuffix(path, "/connect/authorize/callback")
			})
			require.True(t, f.ConsentWasCalled, "the answer has been submitted")

			require.NoError(t, f.revoke(alice, ""))
			if signedOut {
				f.RemoveLoginCookie()
			}

			location := f.follow(t, callback.String(), nil)
			if signedOut {
				require.True(t, isLoginPage(location), "the callback sends the user to sign in: %s", location)
				issued, err := f.codes.RemoveAuthorizationCodesBySubject(context.Background(), alice)
				require.NoError(t, err)
				require.Zero(t, issued, "no code is issued")
				return
			}
			code := location.Query().Get("code")
			require.NotEmpty(t, code, "authorization response: %s", location)
			f.token(t, clientX, redeemCode(code))
		})
	}
}

// pollError polls authReqId at client X and returns the protocol error.
func (f *scene) pollError(t *testing.T, authReqId string) string {
	t.Helper()
	got := f.post(t, integration_common.TokenEndpoint, clientX, pollRequest(authReqId))
	require.Equal(t, http.StatusBadRequest, got.status, "token endpoint: %s", got.body)
	return got.get("error")
}

// A request started before the revocation is gone although the user has not
// answered it yet: approving it afterwards must not yield tokens.
func TestARevokedPendingRequestCannotBeApproved(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{})
			id := f.request(t, clientX, "login_hint", alice)
			require.Equal(t, "authorization_pending", f.pollError(t, id))
			read := f.readRequest(t, id)

			require.NoError(t, f.revoke(alice, client))

			require.Equal(t, "invalid_grant", f.pollError(t, id))
			approved := read
			approveRequest(&approved)
			err := f.requests.UpdateBackchannelAuthenticationRequest(context.Background(), id, &approved, read.Version)
			require.ErrorIs(t, err, storage.ErrNotFound)
			require.Equal(t, "invalid_grant", f.pollError(t, id))
		})
	}
}

func TestRevocationRemovesRequestsThatCannotBeRedeemed(t *testing.T) {
	for stateName, state := range map[string]struct {
		change func(*storage_models.BackchannelAuthenticationRequest)
		answer string
	}{
		"denied": {func(r *storage_models.BackchannelAuthenticationRequest) {
			r.Status = storage_models.BackchannelAuthenticationRequestStatusDenied
		}, "access_denied"},
		"consumed": {func(r *storage_models.BackchannelAuthenticationRequest) {
			r.Status = storage_models.BackchannelAuthenticationRequestStatusConsumed
		}, "invalid_grant"},
		"expired": {func(r *storage_models.BackchannelAuthenticationRequest) {
			approveRequest(r)
			r.ExpirationTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		}, "expired_token"},
	} {
		for scopeName, client := range revocations {
			t.Run(stateName+", "+scopeName, func(t *testing.T) {
				f := newScene(t, setup{})
				id := f.request(t, clientX, "login_hint", alice)
				f.settle(t, id, state.change)
				require.Equal(t, state.answer, f.pollError(t, id))

				require.NoError(t, f.revoke(alice, client))

				_, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
				require.ErrorIs(t, err, storage.ErrNotFound)
				require.Equal(t, "invalid_grant", f.pollError(t, id))
			})
		}
	}
}

// The user of a request is the one the host resolved the hint to. The hint
// itself, which the SubjectId field of the record may hold, names nobody.
func TestARequestBelongsToTheUserItsHintResolvesTo(t *testing.T) {
	for hintName, hint := range map[string]struct{ value, field string }{
		"login_hint":       {"alice@example.com", "alice@example.com"},
		"login_hint_token": {"hint-token-of-alice", ""},
		"id_token_hint":    {"id-token-of-alice", ""},
	} {
		for scopeName, client := range revocations {
			t.Run(hintName+", "+scopeName, func(t *testing.T) {
				f := newScene(t, setup{users: resolvedUsers{hint.value: principal([]string{"123"})}})
				id := f.request(t, clientX, hintName, hint.value)
				require.Equal(t, hint.field, f.readRequest(t, id).SubjectId)
				f.settle(t, id, approveRequest)
				before := f.readRequest(t, id)

				require.NoError(t, f.revoke(hint.value, client))
				require.Equal(t, before, f.readRequest(t, id), "the hint is not a user")

				require.NoError(t, f.revoke("123", client))
				f.requireInvalidGrant(t, clientX, pollRequest(id))
				_, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
				require.ErrorIs(t, err, storage.ErrNotFound)
			})
		}
	}
}

func TestARequestWhoseUserIsNamedOnApprovalIsRevoked(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{users: resolvedUsers{}})
			id := f.request(t, clientX, "login_hint", "somebody")
			require.NoError(t, f.revoke(alice, client))
			f.settle(t, id, func(r *storage_models.BackchannelAuthenticationRequest) {
				approveRequest(r)
				r.Subject = principal([]string{alice})
			})

			require.NoError(t, f.revoke(alice, client))

			f.requireInvalidGrant(t, clientX, pollRequest(id))
		})
	}
}

func TestARequestOfAUserWithSeveralSubjectsBelongsToTheFirst(t *testing.T) {
	for name, client := range revocations {
		t.Run(name, func(t *testing.T) {
			f := newScene(t, setup{users: resolvedUsers{"both": principal([]string{alice, bob})}})
			id := f.request(t, clientX, "login_hint", "both")
			f.settle(t, id, approveRequest)
			before := f.readRequest(t, id)

			require.NoError(t, f.revoke(bob, client))
			require.Equal(t, before, f.readRequest(t, id))

			require.NoError(t, f.revoke(alice, client))
			f.requireInvalidGrant(t, clientX, pollRequest(id))
		})
	}
}

// disabledUser is a user directory in which one user is disabled and which
// knows no other reason to refuse anybody.
type disabledUser string

func (disabledUser) GetProfileData(*models_contexts.ProfileDataRequestContext) {}

func (u disabledUser) IsActive(ctx *models_contexts.IsActiveContext) {
	sub := ctx.Subject.FindFirst(wicket.JwtClaimTypesSubject)
	ctx.IsActive = sub == nil || sub.Value != string(u)
}

// The default user validator names the user of the identity token that a
// request carries as its hint. The revocation and the check of the user find
// the request without the host naming anybody on approval.
func TestAnIdentityTokenHintBelongsToItsUser(t *testing.T) {
	start := func(t *testing.T) (*scene, string) {
		t.Helper()
		f := newScene(t, setup{defaultUsers: true})
		require.NoError(t, f.LoginWithPrincipal(principal([]string{alice})))
		hint := f.token(t, clientX, redeemCode(f.code(t, clientX))).get("id_token")
		require.NotEmpty(t, hint)
		id := f.request(t, clientX, "id_token_hint", hint)
		started := f.readRequest(t, id)
		require.Equal(t, alice, started.GrantSubjectId())
		return f, id
	}
	t.Run("redeemed", func(t *testing.T) {
		f, id := start(t)
		f.settle(t, id, approveRequest)
		require.True(t, f.active(t, f.token(t, clientX, pollRequest(id)).get("access_token")))
	})
	for name, client := range revocations {
		for state, settle := range map[string]func(*storage_models.BackchannelAuthenticationRequest){
			"pending":  nil,
			"approved": approveRequest,
		} {
			t.Run(name+"/"+state, func(t *testing.T) {
				f, id := start(t)
				if settle != nil {
					f.settle(t, id, settle)
				}

				require.NoError(t, f.revoke(bob, client))
				f.readRequest(t, id)

				require.NoError(t, f.revoke(alice, client))
				f.requireInvalidGrant(t, clientX, pollRequest(id))
				_, err := f.requests.FindBackchannelAuthenticationRequest(context.Background(), id)
				require.ErrorIs(t, err, storage.ErrNotFound)
			})
		}
	}
	t.Run("disabled user", func(t *testing.T) {
		f, id := start(t)
		f.settle(t, id, approveRequest)
		f.Profile = disabledUser(alice)

		f.requireInvalidGrant(t, clientX, pollRequest(id))
		require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, f.readRequest(t, id).Status)
	})
}
