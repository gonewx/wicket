// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

const (
	decisionRequestId = "auth-request-id"
	decisionToken     = "secret-notification-token"
	decisionEndpoint  = "https://client.example/ciba/callback?tenant=hidden-tenant"
)

// decisionRequests runs the hooks a test sets around the calls of a request
// store and counts the successful writes.
type decisionRequests struct {
	storage.BackchannelAuthenticationRequestStore
	mu           sync.Mutex
	beforeFind   func()
	beforeUpdate func(ctx context.Context) error
	updates      int
}

func (s *decisionRequests) FindBackchannelAuthenticationRequest(ctx context.Context, requestID string) (*storage_models.BackchannelAuthenticationRequest, error) {
	s.mu.Lock()
	hook := s.beforeFind
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return s.BackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest(ctx, requestID)
}

func (s *decisionRequests) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	hook := s.beforeUpdate
	s.mu.Unlock()
	if hook != nil {
		if err := hook(ctx); err != nil {
			return err
		}
	}
	err := s.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
	if err == nil {
		s.mu.Lock()
		s.updates++
		s.mu.Unlock()
	}
	return err
}

func (s *decisionRequests) writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updates
}

type decisionClock struct{ offset time.Duration }

func (c *decisionClock) Now() time.Time { return time.Now().Add(c.offset) }

// lockedBuffer is a log sink several goroutines may write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// sentPing is one notification as the client received it, with the status the
// request had in the store at that moment.
type sentPing struct {
	requestID     string
	authorization string
	status        storage_models.BackchannelAuthenticationRequestStatus
}

// decisionFixture is a decision service over in-memory stores whose
// notifications go to an in-memory transport, so that it works in a synctest
// bubble.
type decisionFixture struct {
	requests   *decisionRequests
	clients    storage.ClientStore
	client     *storage_models.Client
	resources  storage.ResourceStore
	clock      *decisionClock
	logs       *lockedBuffer
	deliveries *BackchannelAuthenticationDeliveries
	service    *BackchannelAuthenticationDecisionService

	mu sync.Mutex
	// respond answers a notification after it was recorded; nil answers 204.
	respond func(*http.Request) (*http.Response, error)
	pings   []sentPing
}

func (f *decisionFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	var body struct {
		AuthReqID string `json:"auth_req_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	_ = r.Body.Close()
	ping := sentPing{requestID: body.AuthReqID, authorization: r.Header.Get("Authorization")}
	if stored, err := f.requests.BackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest(context.Background(), body.AuthReqID); err == nil {
		ping.status = stored.Status
	}
	f.mu.Lock()
	f.pings = append(f.pings, ping)
	respond := f.respond
	f.mu.Unlock()
	if respond != nil {
		return respond(r)
	}
	return pingAnswer(r, http.StatusNoContent), nil
}

func pingAnswer(r *http.Request, status int) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}
}

func (f *decisionFixture) sent() []sentPing {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.pings)
}

func decisionResource(name string, scopes ...string) *storage_models.ApiResource {
	resource := storage_models.NewApiResource()
	resource.Name = name
	resource.Scopes = scopes
	return resource
}

// newDecisionFixture builds the service over the API resources urn:r1 (s1,
// shared), urn:r2 (s2, shared) and urn:r3 (s3); the scope alone belongs to no
// resource.
func newDecisionFixture(t *testing.T) *decisionFixture {
	t.Helper()
	f := &decisionFixture{
		requests: &decisionRequests{BackchannelAuthenticationRequestStore: memory.NewMemoryBackchannelAuthenticationRequestStore()},
		clock:    &decisionClock{},
		logs:     &lockedBuffer{},
	}
	f.client = storage_models.NewClient()
	f.client.ClientId = "client1"
	f.client.AllowOfflineAccess = true
	f.client.AllowedScopes = []string{"openid", "s1", "s2", "s3", "shared", "alone"}
	clients, err := memory.NewMemoryClientStore([]*storage_models.Client{f.client})
	require.NoError(t, err)
	f.clients = clients
	var apiScopes []*storage_models.ApiScope
	for _, name := range []string{"s1", "s2", "s3", "shared", "alone"} {
		scope := storage_models.NewApiScope()
		scope.Name = name
		apiScopes = append(apiScopes, scope)
	}
	f.resources, err = memory.NewMemoryResourcesStore(
		[]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()},
		[]*storage_models.ApiResource{decisionResource("urn:r1", "s1", "shared"), decisionResource("urn:r2", "s2", "shared"), decisionResource("urn:r3", "s3")},
		apiScopes,
	)
	require.NoError(t, err)
	f.deliveries = NewBackchannelAuthenticationDeliveries(f.logger())
	f.build(NewBackchannelAuthenticationNotificationService(&http.Client{Transport: f}))
	return f
}

func (f *decisionFixture) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (f *decisionFixture) build(notifications services.BackchannelAuthenticationNotificationService) {
	f.service = NewBackchannelAuthenticationDecisionService(
		f.requests, f.clients,
		validators_impl.NewResourceValidator(f.resources, validators_impl.NewScopeParser(), nil),
		notifications, f.deliveries, f.clock, f.logger(),
	)
}

// store puts a pending ping request with a stored subject into the store.
func (f *decisionFixture) store(t *testing.T, change ...func(*storage_models.BackchannelAuthenticationRequest)) *storage_models.BackchannelAuthenticationRequest {
	t.Helper()
	request := &storage_models.BackchannelAuthenticationRequest{
		RequestId:                  decisionRequestId,
		ClientId:                   "client1",
		Subject:                    subjectPrincipal("alice"),
		RequestedScopes:            []string{"openid", "s1", "s2", "offline_access"},
		DeliveryMode:               wicket.BackchannelTokenDeliveryModesPing,
		Status:                     storage_models.BackchannelAuthenticationRequestStatusPending,
		CreationTime:               time.Now(),
		ExpirationTime:             time.Now().Add(5 * time.Minute),
		PollInterval:               5,
		ClientNotificationToken:    decisionToken,
		ClientNotificationEndpoint: decisionEndpoint,
	}
	for _, apply := range change {
		apply(request)
	}
	require.NoError(t, f.requests.StoreBackchannelAuthenticationRequest(t.Context(), request.RequestId, request))
	return f.stored(t, request.RequestId)
}

func (f *decisionFixture) stored(t *testing.T, id string) *storage_models.BackchannelAuthenticationRequest {
	t.Helper()
	stored, err := f.requests.BackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest(context.Background(), id)
	require.NoError(t, err)
	return stored
}

func (f *decisionFixture) approveAll(ctx context.Context) error {
	return f.service.Approve(ctx, decisionRequestId, nil, []string{"openid", "s1", "s2", "offline_access"})
}

// requireUntouched asserts that the request is still exactly before and that
// no notification was sent.
func (f *decisionFixture) requireUntouched(t *testing.T, before *storage_models.BackchannelAuthenticationRequest) {
	t.Helper()
	synctest.Wait()
	require.Equal(t, before, f.stored(t, before.RequestId))
	require.Zero(t, f.requests.writes(), "writes")
	require.Empty(t, f.sent())
}

func TestDecisionApprovePersistsBeforeNotifying(t *testing.T) {
	t.Parallel()
	for name, subject := range map[string]*claims.ClaimsPrincipal{"stored subject": nil, "given subject": subjectPrincipal("bob")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				f.store(t)

				require.NoError(t, f.service.Approve(t.Context(), decisionRequestId, subject, []string{"openid", "s1", "s2", "offline_access"}))
				synctest.Wait()

				require.Equal(t, []sentPing{{decisionRequestId, "Bearer " + decisionToken, storage_models.BackchannelAuthenticationRequestStatusApproved}}, f.sent())
				want := "alice"
				if subject != nil {
					want = "bob"
				}
				require.Equal(t, want, f.stored(t, decisionRequestId).GrantSubjectId())
				require.Empty(t, f.logs.String())
			})
		})
	}
}

func TestDecisionDenyNotifies(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t)

		require.NoError(t, f.service.Deny(t.Context(), decisionRequestId))
		synctest.Wait()

		require.Equal(t, []sentPing{{decisionRequestId, "Bearer " + decisionToken, storage_models.BackchannelAuthenticationRequestStatusDenied}}, f.sent())
	})
}

func TestDecisionPollRequestIsNotNotified(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) {
			r.DeliveryMode = wicket.BackchannelTokenDeliveryModesPoll
		})

		require.NoError(t, f.approveAll(t.Context()))
		synctest.Wait()

		require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, f.stored(t, decisionRequestId).Status)
		require.Empty(t, f.sent())
		require.Empty(t, f.logs.String())
	})
}

// A notification service of the host may not check the delivery mode itself, so
// the decision service calls it for ping requests only.
func TestDecisionCallsNotificationServiceOnlyForPing(t *testing.T) {
	t.Parallel()
	for mode, want := range map[string]int32{
		wicket.BackchannelTokenDeliveryModesPing: 1,
		wicket.BackchannelTokenDeliveryModesPoll: 0,
		wicket.BackchannelTokenDeliveryModesPush: 0,
		"":                                       0,
	} {
		for method, decide := range decisionMethods {
			t.Run(mode+", "+method, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					f := newDecisionFixture(t)
					var calls atomic.Int32
					f.build(notifyFunc(func(context.Context, *storage_models.BackchannelAuthenticationRequest) error {
						calls.Add(1)
						return nil
					}))
					f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) { r.DeliveryMode = mode })

					require.NoError(t, decide(f))
					synctest.Wait()

					require.Equal(t, want, calls.Load())
				})
			})
		}
	}
}

func TestDecisionApproveRequiresSubject(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ stored, given *claims.ClaimsPrincipal }{
		"none":                    {nil, nil},
		"stored without sub":      {claims.NewClaimsPrincipal(), nil},
		"given without sub":       {subjectPrincipal("alice"), claims.NewClaimsPrincipal()},
		"given sub is no string":  {subjectPrincipal("alice"), subjectPrincipal(42)},
		"given sub is empty":      {subjectPrincipal("alice"), subjectPrincipal("")},
		"stored sub is no string": {subjectPrincipal(42), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) { r.Subject = tc.stored })

				// The subject is checked before the scopes.
				err := f.service.Approve(t.Context(), decisionRequestId, tc.given, nil)

				require.ErrorIs(t, err, services.ErrBackchannelAuthenticationSubjectRequired)
				f.requireUntouched(t, before)
			})
		})
	}
}

func TestDecisionApproveValidatesScopes(t *testing.T) {
	t.Parallel()
	requested := []string{"openid", "s1", "s2", "offline_access"}
	for name, tc := range map[string]struct {
		scopes []string
		want   []string
	}{
		"nil":                 {nil, nil},
		"empty":               {[]string{}, nil},
		"unrequested":         {[]string{"openid", "s1", "s3"}, nil},
		"all and unrequested": {append(slices.Clone(requested), "s3"), nil},
		"empty value":         {[]string{"openid", ""}, nil},
		"without openid":      {[]string{"s1", "s2", "offline_access"}, nil},
		"all":                 {requested, requested},
		"all in other order":  {[]string{"offline_access", "s2", "s1", "openid", "s1"}, requested},
		"subset":              {[]string{"openid", "s1"}, []string{"openid", "s1"}},
		"repeated subset":     {[]string{"openid", "s1", "s1", "openid"}, []string{"openid", "s1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t)

				err := f.service.Approve(t.Context(), decisionRequestId, nil, tc.scopes)

				if tc.want == nil {
					require.ErrorIs(t, err, services.ErrBackchannelAuthenticationScopesInvalid)
					f.requireUntouched(t, before)
					return
				}
				require.NoError(t, err)
				synctest.Wait()
				stored := f.stored(t, decisionRequestId)
				require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, stored.Status)
				require.Equal(t, tc.want, stored.RequestedScopes)
				require.Len(t, f.sent(), 1)
			})
		})
	}
}

func TestDecisionApproveAcceptsNoOpenIdWhenNotRequested(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) { r.RequestedScopes = []string{"s1", "s2"} })
		require.NoError(t, f.service.Approve(t.Context(), decisionRequestId, nil, []string{"s1"}))
		synctest.Wait()
		require.Equal(t, []string{"s1"}, f.stored(t, decisionRequestId).RequestedScopes)
	})
}

func TestDecisionApproveNarrowsResources(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		requestedScopes []string
		resources       []string
		approved        []string
		want            []string
		refused         bool
	}{
		"all scopes keep the resources": {
			[]string{"openid", "s1"}, []string{"urn:r1", "urn:unknown"}, []string{"openid", "s1"}, []string{"urn:r1", "urn:unknown"}, false,
		},
		"every resource still reached": {
			[]string{"openid", "s1", "s2", "alone"}, []string{"urn:r1", "urn:r2"}, []string{"openid", "s1", "s2"}, []string{"urn:r1", "urn:r2"}, false,
		},
		"one of two dropped": {
			[]string{"openid", "s1", "s2"}, []string{"urn:r1", "urn:r2"}, []string{"openid", "s2"}, []string{"urn:r2"}, false,
		},
		"two of three dropped": {
			[]string{"openid", "s1", "s2", "s3"}, []string{"urn:r1", "urn:r2", "urn:r3"}, []string{"openid", "s3"}, []string{"urn:r3"}, false,
		},
		"shared scope keeps both": {
			[]string{"openid", "s1", "shared"}, []string{"urn:r1", "urn:r2"}, []string{"openid", "shared"}, []string{"urn:r1", "urn:r2"}, false,
		},
		"identity scope only": {
			[]string{"openid", "s1"}, []string{"urn:r1"}, []string{"openid"}, nil, false,
		},
		"identity scope and offline_access": {
			[]string{"openid", "s1", "s2", "offline_access"}, []string{"urn:r1", "urn:r2"}, []string{"openid", "offline_access"}, nil, false,
		},
		"scope of no resource": {
			[]string{"openid", "s1", "alone"}, []string{"urn:r1"}, []string{"openid", "alone"}, nil, false,
		},
		"scope of an unrequested resource": {
			[]string{"openid", "s1", "s2"}, []string{"urn:r1"}, []string{"openid", "s2"}, nil, true,
		},
		"scopes of no resource and of an unrequested one": {
			[]string{"openid", "s1", "s2", "alone"}, []string{"urn:r1"}, []string{"openid", "alone", "s2"}, nil, true,
		},
		"no resource requested": {
			[]string{"openid", "s1", "s2"}, nil, []string{"openid", "s2"}, nil, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) {
					r.RequestedScopes = tc.requestedScopes
					r.RequestedResourceGaps = tc.resources
				})

				err := f.service.Approve(t.Context(), decisionRequestId, nil, tc.approved)

				if tc.refused {
					require.ErrorIs(t, err, services.ErrBackchannelAuthenticationScopesInvalid)
					f.requireUntouched(t, before)
					return
				}
				require.NoError(t, err)
				synctest.Wait()
				stored := f.stored(t, decisionRequestId)
				require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, stored.Status)
				require.Equal(t, tc.approved, stored.RequestedScopes)
				require.Equal(t, tc.want, stored.RequestedResourceGaps)
				require.Len(t, f.sent(), 1)
			})
		})
	}
}

func TestDecisionApproveResourceLookupFailure(t *testing.T) {
	t.Parallel()
	narrow := func(f *decisionFixture) error {
		return f.service.Approve(context.Background(), decisionRequestId, nil, []string{"openid", "s1"})
	}
	withResources := func(r *storage_models.BackchannelAuthenticationRequest) {
		r.RequestedResourceGaps = []string{"urn:r1", "urn:r2"}
	}
	rebuild := func(f *decisionFixture) {
		f.build(NewBackchannelAuthenticationNotificationService(&http.Client{Transport: f}))
	}
	for name, tc := range map[string]struct {
		break_ func(*decisionFixture)
		want   error
	}{
		"client lookup fails": {func(f *decisionFixture) {
			f.clients = &storeerrecho.ClientStore{Inner: f.clients, Fail: storeerrecho.All}
		}, storeerrecho.ErrEcho},
		"scope lookup fails": {func(f *decisionFixture) {
			f.resources = &storeerrecho.ResourceStore{Inner: f.resources, Fail: storeerrecho.Only("FindResourcesByScope")}
		}, storeerrecho.ErrEcho},
		"resource lookup fails": {func(f *decisionFixture) {
			f.resources = &storeerrecho.ResourceStore{Inner: f.resources, Fail: storeerrecho.Only("FindApiResourcesByName")}
		}, storeerrecho.ErrEcho},
		"client disabled": {func(f *decisionFixture) { f.client.Enabled = false }, storage.ErrNotFound},
		"client removed": {func(f *decisionFixture) {
			f.clients, _ = memory.NewMemoryClientStore(nil)
		}, storage.ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t, withResources)
				tc.break_(f)
				rebuild(f)

				require.ErrorIs(t, narrow(f), tc.want)
				f.requireUntouched(t, before)
			})
		})
	}

	t.Run("invalid scopes keep the resources", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newDecisionFixture(t)
			f.store(t, withResources)
			f.client.AllowedScopes = []string{"openid", "s2"}
			rebuild(f)

			require.NoError(t, narrow(f))
			synctest.Wait()
			stored := f.stored(t, decisionRequestId)
			require.Equal(t, []string{"openid", "s1"}, stored.RequestedScopes)
			require.Equal(t, []string{"urn:r1", "urn:r2"}, stored.RequestedResourceGaps)
			require.Len(t, f.sent(), 1)
		})
	})
}

func TestDecisionExpiredRequestIsRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		offset  time.Duration
		never   bool
		expired bool
	}{
		"before the end": {5*time.Minute - 1, false, false},
		"at the end":     {5 * time.Minute, false, false},
		"after the end":  {5*time.Minute + 1, false, true},
		"without an end": {24 * time.Hour, true, false},
	} {
		for method, decide := range decisionMethods {
			t.Run(name+", "+method, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					f := newDecisionFixture(t)
					before := f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) {
						if tc.never {
							r.ExpirationTime = time.Time{}
						}
					})
					f.clock.offset = tc.offset

					err := decide(f)

					if tc.expired {
						require.ErrorIs(t, err, services.ErrBackchannelAuthenticationRequestExpired)
						f.requireUntouched(t, before)
						return
					}
					require.NoError(t, err)
					synctest.Wait()
					require.Len(t, f.sent(), 1)
				})
			})
		}
	}
}

// decisionMethods are both decisions on the request of a fixture.
var decisionMethods = map[string]func(*decisionFixture) error{
	"approve": func(f *decisionFixture) error { return f.approveAll(context.Background()) },
	"deny":    func(f *decisionFixture) error { return f.service.Deny(context.Background(), decisionRequestId) },
}

func TestDecisionRepeatedDecisionIsRefused(t *testing.T) {
	t.Parallel()
	for first, decideFirst := range decisionMethods {
		for second, decideSecond := range decisionMethods {
			t.Run(first+" then "+second, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					f := newDecisionFixture(t)
					f.store(t)
					require.NoError(t, decideFirst(f))
					synctest.Wait()
					settled := f.stored(t, decisionRequestId)
					// A settled request is reported as such, expired or not.
					f.clock.offset = time.Hour

					require.ErrorIs(t, decideSecond(f), services.ErrBackchannelAuthenticationRequestSettled)

					synctest.Wait()
					require.Equal(t, settled, f.stored(t, decisionRequestId))
					require.Equal(t, 1, f.requests.writes())
					require.Len(t, f.sent(), 1)
				})
			})
		}
	}
	for method, decide := range decisionMethods {
		t.Run("redeemed then "+method, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) {
					r.Status = storage_models.BackchannelAuthenticationRequestStatusConsumed
				})
				require.ErrorIs(t, decide(f), services.ErrBackchannelAuthenticationRequestSettled)
				f.requireUntouched(t, before)
			})
		})
	}
}

func TestDecisionMissingRequest(t *testing.T) {
	t.Parallel()
	for method, decide := range decisionMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				require.ErrorIs(t, decide(f), storage.ErrNotFound)
				synctest.Wait()
				_, err := f.requests.FindBackchannelAuthenticationRequest(t.Context(), decisionRequestId)
				require.ErrorIs(t, err, storage.ErrNotFound)
				require.Empty(t, f.sent())
			})
		})
	}
}

func TestDecisionRequestRevokedBeforeWrite(t *testing.T) {
	t.Parallel()
	for _, conflictFirst := range []bool{false, true} {
		for method, decide := range decisionMethods {
			t.Run(fmt.Sprintf("%s, conflict first %t", method, conflictFirst), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					f := newDecisionFixture(t)
					f.store(t)
					f.requests.beforeUpdate = func(ctx context.Context) error {
						removed, err := f.requests.RemoveBackchannelAuthenticationRequestsBySubject(ctx, "alice")
						require.NoError(t, err)
						require.Equal(t, 1, removed)
						if conflictFirst {
							return storage.ErrVersionConflict
						}
						return nil
					}

					require.ErrorIs(t, decide(f), storage.ErrNotFound)

					synctest.Wait()
					_, err := f.requests.FindBackchannelAuthenticationRequest(t.Context(), decisionRequestId)
					require.ErrorIs(t, err, storage.ErrNotFound)
					require.Empty(t, f.sent())
				})
			})
		}
	}
}

func TestDecisionRetriesAfterConcurrentPoll(t *testing.T) {
	t.Parallel()
	// poll writes back a poll, as the token endpoint does.
	poll := func(t *testing.T, f *decisionFixture) *storage_models.BackchannelAuthenticationRequest {
		current := f.stored(t, decisionRequestId)
		polled := *current
		now := time.Now()
		polled.LastPollTime = &now
		polled.PollInterval += 5
		require.NoError(t, f.requests.BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(t.Context(), decisionRequestId, &polled, current.Version))
		return f.stored(t, decisionRequestId)
	}
	for method, decide := range decisionMethods {
		for _, conflicts := range []int{1, 7, 8} {
			t.Run(fmt.Sprintf("%s after %d conflicts", method, conflicts), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					f := newDecisionFixture(t)
					f.store(t)
					attempts := 0
					var last *storage_models.BackchannelAuthenticationRequest
					f.requests.beforeUpdate = func(context.Context) error {
						if attempts++; attempts <= conflicts {
							last = poll(t, f)
						}
						return nil
					}

					err := decide(f)
					synctest.Wait()

					require.NotNil(t, last, "no write was attempted")
					stored := f.stored(t, decisionRequestId)
					require.Equal(t, last.LastPollTime, stored.LastPollTime)
					require.Equal(t, last.PollInterval, stored.PollInterval)
					if conflicts == 8 {
						require.ErrorIs(t, err, storage.ErrVersionConflict)
						require.Equal(t, 8, attempts)
						require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusPending, stored.Status)
						require.Empty(t, f.sent())
						return
					}
					require.NoError(t, err)
					require.NotEqual(t, storage_models.BackchannelAuthenticationRequestStatusPending, stored.Status)
					require.Len(t, f.sent(), 1)
				})
			})
		}
	}
}

// sharingRequests hands out the same record to every reader, which the
// contract of the store does not forbid.
type sharingRequests struct {
	storage.BackchannelAuthenticationRequestStore
	shared *storage_models.BackchannelAuthenticationRequest
}

func (s *sharingRequests) FindBackchannelAuthenticationRequest(context.Context, string) (*storage_models.BackchannelAuthenticationRequest, error) {
	return s.shared, nil
}

func TestDecisionConcurrentDecisionsNotifyOnce(t *testing.T) {
	t.Parallel()
	t.Run("one wins", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const deciders = 16
			f := newDecisionFixture(t)
			f.store(t)
			// Every decider has read the pending request before one writes.
			var read sync.WaitGroup
			read.Add(deciders)
			var once sync.Map
			f.requests.beforeUpdate = func(ctx context.Context) error {
				if _, waited := once.LoadOrStore(ctx.Value(deciderKey{}), true); !waited {
					read.Done()
					read.Wait()
				}
				return nil
			}
			errs := make([]error, deciders)
			var done sync.WaitGroup
			for i := range deciders {
				done.Go(func() {
					ctx := context.WithValue(context.Background(), deciderKey{}, i)
					if i%2 == 0 {
						errs[i] = f.approveAll(ctx)
					} else {
						errs[i] = f.service.Deny(ctx, decisionRequestId)
					}
				})
			}
			done.Wait()
			synctest.Wait()

			succeeded := 0
			for _, err := range errs {
				if err == nil {
					succeeded++
					continue
				}
				require.ErrorIs(t, err, services.ErrBackchannelAuthenticationRequestSettled)
			}
			require.Equal(t, 1, succeeded)
			require.Equal(t, 1, f.requests.writes())
			require.Len(t, f.sent(), 1)
		})
	})
	t.Run("the record of the store is not modified", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newDecisionFixture(t)
			shared := f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) {
				r.RequestedResourceGaps = []string{"urn:r1", "urn:r2"}
			})
			want := *shared
			want.RequestedScopes = slices.Clone(shared.RequestedScopes)
			want.RequestedResourceGaps = slices.Clone(shared.RequestedResourceGaps)
			f.requests.BackchannelAuthenticationRequestStore = &sharingRequests{f.requests.BackchannelAuthenticationRequestStore, shared}

			require.NoError(t, f.service.Approve(t.Context(), decisionRequestId, subjectPrincipal("bob"), []string{"openid", "s2"}))
			synctest.Wait()

			require.Equal(t, 1, f.requests.writes())
			require.Equal(t, &want, shared)
		})
	})
}

type deciderKey struct{}

// hang makes the client accept a notification and answer it only once release
// is called, or when the notification is given up.
func (f *decisionFixture) hang() (release func()) {
	released := make(chan struct{})
	f.respond = func(r *http.Request) (*http.Response, error) {
		select {
		case <-released:
			return pingAnswer(r, http.StatusNoContent), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return sync.OnceFunc(func() { close(released) })
}

func TestDecisionReturnsBeforeSlowNotification(t *testing.T) {
	t.Parallel()
	for method, decide := range decisionMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				f.store(t)
				release := f.hang()
				defer release()
				start := time.Now()

				require.NoError(t, decide(f))

				require.Zero(t, time.Since(start))
				synctest.Wait()
				require.Len(t, f.sent(), 1)
			})
		})
	}
}

func TestDecisionNotificationSurvivesCallerCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t)
		release := f.hang()
		ctx, cancel := context.WithCancel(t.Context())

		require.NoError(t, f.approveAll(ctx))
		cancel()
		synctest.Wait()
		release()
		synctest.Wait()

		require.Len(t, f.sent(), 1)
		require.Empty(t, f.logs.String(), "the notification was answered")
	})
}

const decisionNotificationFailure = "level=ERROR msg=\"Backchannel authentication request notification failed\" clientId=client1"

func TestDecisionNotificationFailureKeepsDecision(t *testing.T) {
	t.Parallel()
	answer := func(status int) func(*http.Request) (*http.Response, error) {
		return func(r *http.Request) (*http.Response, error) {
			response := pingAnswer(r, status)
			response.Header.Set("Location", "https://elsewhere.example/target")
			return response, nil
		}
	}
	for name, tc := range map[string]struct {
		respond func(*http.Request) (*http.Response, error)
		change  func(*storage_models.BackchannelAuthenticationRequest)
		unsent  bool
	}{
		"307":        {respond: answer(http.StatusTemporaryRedirect)},
		"404":        {respond: answer(http.StatusNotFound)},
		"502":        {respond: answer(http.StatusBadGateway)},
		"no answer":  {respond: func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") }},
		"panic":      {respond: func(*http.Request) (*http.Response, error) { panic("broken transport") }},
		"bad record": {change: func(r *storage_models.BackchannelAuthenticationRequest) { r.ClientNotificationToken = "" }, unsent: true},
		"never answers": {respond: func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}},
	} {
		for method, decide := range decisionMethods {
			t.Run(name+", "+method, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					f := newDecisionFixture(t)
					f.respond = tc.respond
					if tc.change != nil {
						f.store(t, tc.change)
					} else {
						f.store(t)
					}

					require.NoError(t, decide(f))
					// Long enough for the deadline of a notification, and for
					// a retry that must not happen.
					time.Sleep(time.Hour)
					synctest.Wait()

					want := 1
					if tc.unsent {
						want = 0
					}
					require.Len(t, f.sent(), want)
					require.Equal(t, 1, f.requests.writes())
					require.NotEqual(t, storage_models.BackchannelAuthenticationRequestStatusPending, f.stored(t, decisionRequestId).Status)
					require.Equal(t, 1, strings.Count(f.logs.String(), decisionNotificationFailure), f.logs.String())
					require.Equal(t, 1, strings.Count(f.logs.String(), "level="), f.logs.String())
				})
			})
		}
	}
}

func TestDecisionStoreFailureSendsNothing(t *testing.T) {
	t.Parallel()
	for method, decide := range decisionMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t)
				unavailable := errors.New("store unavailable")
				f.requests.beforeUpdate = func(context.Context) error { return unavailable }

				require.ErrorIs(t, decide(f), unavailable)
				f.requireUntouched(t, before)
			})
		})
	}
}

// closing starts Close in the background and returns a function that reports
// whether it has returned.
func (f *decisionFixture) closing(t *testing.T) (returned func() bool) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f.deliveries.Close() }()
	var finished bool
	return func() bool {
		synctest.Wait()
		select {
		case err := <-done:
			require.NoError(t, err)
			finished = true
		default:
		}
		return finished
	}
}

func TestDecisionCloseWaitsForNotification(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t)
		release := f.hang()
		require.NoError(t, f.approveAll(t.Context()))
		start := time.Now()

		returned := f.closing(t)

		require.False(t, returned(), "Close returned while a notification was in flight")
		require.NoError(t, f.deliveries.Close(), "a second Close does not wait")
		release()
		require.True(t, returned())
		require.Zero(t, time.Since(start), "Close returns as soon as the work has ended")
		require.Len(t, f.sent(), 1)
		require.Empty(t, f.logs.String())
	})
}

func TestDecisionCloseWaitsForPendingWrite(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t)
		write := make(chan struct{})
		f.requests.beforeUpdate = func(context.Context) error { <-write; return nil }
		release := f.hang()
		decided := make(chan error, 1)
		go func() { decided <- f.approveAll(context.Background()) }()
		synctest.Wait()

		returned := f.closing(t)

		require.False(t, returned(), "Close returned while a decision was being written")
		close(write)
		synctest.Wait()
		require.NoError(t, <-decided)
		require.Len(t, f.sent(), 1)
		require.False(t, returned(), "Close returned between the decision and its notification")
		release()
		require.True(t, returned())
		require.Empty(t, f.logs.String())
	})
}

func TestDecisionCloseRacesWithApprovals(t *testing.T) {
	t.Parallel()
	const requests = 200
	f := newDecisionFixture(t)
	ids := make([]string, requests)
	for i := range ids {
		ids[i] = fmt.Sprintf("request-%d", i)
		f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) { r.RequestId = ids[i] })
	}
	errs := make([]error, requests)
	start := make(chan struct{})
	var approvals sync.WaitGroup
	for i, id := range ids {
		approvals.Go(func() {
			<-start
			errs[i] = f.service.Approve(context.Background(), id, nil, []string{"openid", "s1"})
		})
	}
	closed := make(chan []sentPing, 1)
	go func() {
		<-start
		if err := f.deliveries.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
		closed <- f.sent()
	}()
	close(start)
	approvals.Wait()
	notified := map[string]int{}
	for _, ping := range <-closed {
		notified[ping.requestID]++
	}

	for i, id := range ids {
		switch err := errs[i]; {
		case err == nil:
			require.Equal(t, 1, notified[id], "%s was approved and has to be notified before Close returns", id)
			require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusApproved, f.stored(t, id).Status)
		default:
			require.ErrorIs(t, err, services.ErrBackchannelAuthenticationDecisionServiceClosed)
			require.Zero(t, notified[id])
			require.Equal(t, storage_models.BackchannelAuthenticationRequestStatusPending, f.stored(t, id).Status)
		}
	}
	require.Len(t, f.sent(), len(notified), "nothing is sent after Close")
}

func TestDecisionCloseIsBounded(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// block makes the decision or its notification hang and returns
		// what lets it go at the end of the test.
		block func(*decisionFixture) func()
		// ends tells that the cancellation ends what hangs.
		ends bool
	}{
		"client does not answer": {func(f *decisionFixture) func() {
			// The deadline of the notification has to be later than that of
			// Close: Close ends the notification.
			f.build(notifyFunc(func(ctx context.Context, _ *storage_models.BackchannelAuthenticationRequest) error {
				<-ctx.Done()
				return ctx.Err()
			}))
			return func() {}
		}, true},
		"transport ignores its context": {func(f *decisionFixture) func() {
			released := make(chan struct{})
			f.respond = func(r *http.Request) (*http.Response, error) {
				<-released
				return pingAnswer(r, http.StatusNoContent), nil
			}
			return func() { close(released) }
		}, false},
		"store write hangs": {func(f *decisionFixture) func() {
			f.requests.beforeUpdate = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
			return func() {}
		}, true},
		"store write ignores its context": {func(f *decisionFixture) func() {
			released := make(chan struct{})
			f.requests.beforeUpdate = func(context.Context) error { <-released; return errors.New("too late") }
			return func() { close(released) }
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				f.store(t)
				release := tc.block(f)
				decided := make(chan struct{})
				go func() {
					defer close(decided)
					_ = f.approveAll(context.Background())
				}()
				synctest.Wait()
				start := time.Now()

				require.NoError(t, f.deliveries.Close())

				require.Equal(t, 5*time.Second, time.Since(start))
				logs := f.logs.String()
				require.Equal(t, 1, strings.Count(logs, "level=WARN"), logs)
				require.Contains(t, logs, "msg=\"Backchannel authentication decisions or notifications did not finish before the container closed\" count=1\n", "the record holds the count only")
				require.NotContains(t, logs, decisionRequestId)
				synctest.Wait()
				if tc.ends {
					require.Zero(t, f.deliveries.inFlight(), "the canceled work has ended")
				} else {
					require.Equal(t, 1, f.deliveries.inFlight())
				}
				release()
				<-decided
				synctest.Wait()
				require.Zero(t, f.deliveries.inFlight())
			})
		})
	}
}

// notifyFunc is a notification service of a host.
type notifyFunc func(context.Context, *storage_models.BackchannelAuthenticationRequest) error

func (n notifyFunc) Notify(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
	return n(ctx, request)
}

func TestDecisionAfterCloseIsRefused(t *testing.T) {
	t.Parallel()
	for method, decide := range decisionMethods {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				before := f.store(t)
				require.NoError(t, f.deliveries.Close())

				require.ErrorIs(t, decide(f), services.ErrBackchannelAuthenticationDecisionServiceClosed)
				f.requireUntouched(t, before)
				require.ErrorIs(t, f.service.Deny(t.Context(), "missing"), services.ErrBackchannelAuthenticationDecisionServiceClosed)
			})
		})
	}
}

// A panic of a store ends the registration, so that Close does not wait for it.
func TestDecisionPanickingStoreDoesNotHoldClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		f.store(t)
		f.requests.beforeUpdate = func(context.Context) error { panic("broken store") }
		require.Panics(t, func() { _ = f.approveAll(t.Context()) })
		start := time.Now()
		require.NoError(t, f.deliveries.Close())
		require.Zero(t, time.Since(start))
	})
}

func TestDecisionNotificationLogIsRedacted(t *testing.T) {
	t.Parallel()
	text := func(r *http.Request) string {
		return "dial tcp 127.0.0.1:1: " + decisionRequestId + " " + r.Header.Get("Authorization") + " " + r.URL.String() + " " + r.URL.RequestURI() + " " + r.URL.Path + " " + r.URL.RawQuery + " hidden-tenant: connection refused"
	}
	for name, build := range map[string]func(*decisionFixture){
		"default service": func(f *decisionFixture) {
			f.respond = func(r *http.Request) (*http.Response, error) { return nil, errors.New(text(r)) }
		},
		"panicking transport": func(f *decisionFixture) {
			f.respond = func(r *http.Request) (*http.Response, error) { panic(text(r)) }
		},
		"service of the host": func(f *decisionFixture) {
			f.build(notifyFunc(func(_ context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
				r, err := http.NewRequest(http.MethodPost, request.ClientNotificationEndpoint, nil)
				if err != nil {
					return err
				}
				r.Header.Set("Authorization", "Bearer "+request.ClientNotificationToken)
				return errors.New(text(r))
			}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				build(f)
				f.store(t)

				require.NoError(t, f.approveAll(t.Context()))
				synctest.Wait()

				logs := f.logs.String()
				require.Equal(t, 1, strings.Count(logs, decisionNotificationFailure), logs)
				require.Contains(t, logs, "dial tcp 127.0.0.1:1:")
				require.Contains(t, logs, "connection refused")
				for _, secret := range []string{decisionRequestId, decisionToken, decisionEndpoint, "/ciba/callback", "tenant=", "hidden-tenant"} {
					require.NotContains(t, logs, secret)
				}
			})
		})
	}
}

// The text of nested *url.Error values is not logged, only what they wrap, and
// a service without a logger works as well.
func TestDecisionNotificationLogDropsNestedUrlErrors(t *testing.T) {
	t.Parallel()
	for name, nilLogger := range map[string]bool{"logged": false, "nil logger": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				f.build(notifyFunc(func(_ context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
					failed := &url.Error{Op: "Post", URL: request.ClientNotificationEndpoint, Err: errors.New("connection refused")}
					return fmt.Errorf("notify: %w", &url.Error{Op: "Post", URL: request.ClientNotificationEndpoint, Err: failed})
				}))
				if nilLogger {
					f.service.logger = nil
				}
				f.store(t)

				require.NoError(t, f.approveAll(t.Context()))
				synctest.Wait()

				if nilLogger {
					require.Empty(t, f.logs.String())
					return
				}
				require.Contains(t, f.logs.String(), decisionNotificationFailure+" error=\"connection refused\"\n")
				require.Equal(t, 1, strings.Count(f.logs.String(), "level="))
			})
		})
	}
}

type notificationContextKey struct{}

// The notification keeps the values of the context the decision was made with,
// a trace for example.
func TestDecisionNotificationKeepsContextValues(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newDecisionFixture(t)
		got := make(chan any, 1)
		f.build(notifyFunc(func(ctx context.Context, _ *storage_models.BackchannelAuthenticationRequest) error {
			got <- ctx.Value(notificationContextKey{})
			return nil
		}))
		f.store(t)

		require.NoError(t, f.approveAll(context.WithValue(t.Context(), notificationContextKey{}, "of the decision")))
		require.Equal(t, "of the decision", <-got)
	})
}

// The decision service redacts the errors of every store it reads or writes.
func TestStoreErrRedactionBackchannelAuthenticationDecisionService(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fail func(*decisionFixture)
		deny bool
		want string
	}{
		"approve find":   {fail: failingRequests("FindBackchannelAuthenticationRequest"), want: "find backchannel authentication request: " + echoErrorType},
		"approve update": {fail: failingRequests("UpdateBackchannelAuthenticationRequest"), want: "update backchannel authentication request: " + echoErrorType},
		"deny find":      {fail: failingRequests("FindBackchannelAuthenticationRequest"), deny: true, want: "find backchannel authentication request: " + echoErrorType},
		"deny update":    {fail: failingRequests("UpdateBackchannelAuthenticationRequest"), deny: true, want: "update backchannel authentication request: " + echoErrorType},
		"client": {fail: func(f *decisionFixture) {
			f.clients = &storeerrecho.ClientStore{Inner: f.clients, Fail: storeerrecho.All}
		}, want: "find backchannel authentication client: find client by id: " + echoErrorType},
		"resources": {fail: func(f *decisionFixture) {
			f.resources = &storeerrecho.ResourceStore{Inner: f.resources, Fail: storeerrecho.All}
		}, want: "validate approved scopes: find resources by scope: " + echoErrorType},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newDecisionFixture(t)
				f.store(t, func(r *storage_models.BackchannelAuthenticationRequest) { r.RequestedResourceGaps = []string{"urn:r1"} })
				tc.fail(f)
				f.build(NewBackchannelAuthenticationNotificationService(&http.Client{Transport: f}))

				var err error
				if tc.deny {
					err = f.service.Deny(t.Context(), decisionRequestId)
				} else {
					err = f.service.Approve(t.Context(), decisionRequestId, nil, []string{"openid", "s1"})
				}
				synctest.Wait()

				requireStoreErrRedacted(t, err, tc.want, f.logs.String(), decisionRequestId, decisionToken, decisionEndpoint)
				require.Empty(t, f.sent())
			})
		})
	}
}

func failingRequests(method string) func(*decisionFixture) {
	return func(f *decisionFixture) {
		f.requests.BackchannelAuthenticationRequestStore = &storeerrecho.BackchannelAuthenticationRequestStore{
			Inner: f.requests.BackchannelAuthenticationRequestStore, Fail: storeerrecho.Only(method),
		}
	}
}

var _ io.Writer = (*lockedBuffer)(nil)
