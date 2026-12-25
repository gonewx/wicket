// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/storage"
)

// recordingConsentStore captures the key and message handed to Write so tests
// can assert the answer lands under the key the authorize callback expects.
type recordingConsentStore struct {
	key     string
	message *messages.Message[*messages.ConsentResponse]
	writes  int
}

func (s *recordingConsentStore) Write(ctx context.Context, id string, message *messages.Message[*messages.ConsentResponse]) error {
	s.key = id
	s.message = message
	s.writes++
	return nil
}

func (s *recordingConsentStore) Read(ctx context.Context, id string) (*messages.Message[*messages.ConsentResponse], error) {
	return nil, nil
}

func (s *recordingConsentStore) Delete(ctx context.Context, id string) error { return nil }

// subjectOnlySession is a minimal UserSession fake whose only meaningful
// behavior is returning a fixed authenticated principal from GetUser.
type subjectOnlySession struct{ user *claims.ClaimsPrincipal }

func (s *subjectOnlySession) EnsureSessionIdCookie(ctx context.Context) error { return nil }
func (s *subjectOnlySession) RemoveSessionIdCookie() error                    { return nil }
func (s *subjectOnlySession) CreateSessionId(ctx context.Context, principal *claims.ClaimsPrincipal, properties *auth.Properties) (string, error) {
	return "", nil
}
func (s *subjectOnlySession) GetSessionId() string                                   { return "" }
func (s *subjectOnlySession) GetClientList() ([]string, error)                       { return nil, nil }
func (s *subjectOnlySession) GetUser() *claims.ClaimsPrincipal                       { return s.user }
func (s *subjectOnlySession) AddClientId(ctx context.Context, clientId string) error { return nil }
func (s *subjectOnlySession) Item(string) (any, bool)                                { return nil, false }
func (s *subjectOnlySession) SetItem(string, any)                                    {}

func consentRequestWithParameters(parameters url.Values) *messages.AuthorizationRequest {
	return &messages.AuthorizationRequest{Parameters: parameters}
}

// TestInteractionServiceGrantConsentStoresAnswerUnderDerivedKey verifies the
// answer is written under the subject+parameters key and stamped with the
// injected clock, which is what the authorize callback relies on to pick the
// answer back up.
func TestInteractionServiceGrantConsentStoresAnswerUnderDerivedKey(t *testing.T) {
	t.Parallel()

	store := &recordingConsentStore{}
	clock := newSessionStateClock()
	svc := &InteractionService{consent: NewConsentService(nil, nil), consentStore: store, clock: clock}

	parameters := url.Values{"client_id": {"client"}, "scope": {"openid profile"}}
	response := &messages.ConsentResponse{ScopesValuesConsented: []string{"openid", "profile"}}

	if err := svc.GrantConsent(context.Background(), consentRequestWithParameters(parameters), response, "alice"); err != nil {
		t.Fatalf("GrantConsent: %v", err)
	}
	if store.writes != 1 {
		t.Fatalf("writes = %d, want 1", store.writes)
	}
	if want := storage.ConsentMessageKey("alice", parameters); store.key != want {
		t.Fatalf("stored key = %q, want %q", store.key, want)
	}
	if store.message == nil || store.message.Data != response {
		t.Fatalf("stored message does not carry the consent response")
	}
	if want := clock.Now().Unix(); store.message.Created != want {
		t.Fatalf("message.Created = %d, want %d", store.message.Created, want)
	}
}

// TestInteractionServiceGrantConsentFallsBackToSessionSubject verifies that an
// empty subject argument resolves the subject from the current user session,
// so the key still matches what the callback derives from its own session.
func TestInteractionServiceGrantConsentFallsBackToSessionSubject(t *testing.T) {
	t.Parallel()

	store := &recordingConsentStore{}
	svc := &InteractionService{
		consent:      NewConsentService(nil, nil),
		consentStore: store,
		clock:        newSessionStateClock(),
		user:         &subjectOnlySession{user: principalWithSubject("bob")},
	}

	parameters := url.Values{"client_id": {"client"}}
	if err := svc.GrantConsent(context.Background(), consentRequestWithParameters(parameters), &messages.ConsentResponse{}, ""); err != nil {
		t.Fatalf("GrantConsent: %v", err)
	}
	if want := storage.ConsentMessageKey("bob", parameters); store.key != want {
		t.Fatalf("stored key = %q, want %q", store.key, want)
	}
}

// TestInteractionServiceGrantConsentWithoutStoreDoesNotFail verifies the
// degraded wiring (no consent store or no request) stays a silent no-op
// instead of failing the interaction.
func TestInteractionServiceGrantConsentWithoutStoreDoesNotFail(t *testing.T) {
	t.Parallel()

	tests := map[string]*InteractionService{
		"nil store":   {consent: NewConsentService(nil, nil)},
		"nil request": {consent: NewConsentService(nil, nil), consentStore: &recordingConsentStore{}},
	}
	for name, svc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var request *messages.AuthorizationRequest
			if svc.consentStore == nil {
				request = consentRequestWithParameters(url.Values{})
			}
			if err := svc.GrantConsent(context.Background(), request, &messages.ConsentResponse{}, "alice"); err != nil {
				t.Fatalf("GrantConsent: %v", err)
			}
		})
	}
}

// failingConsentStore rejects every write with a fixed error.
type failingConsentStore struct{ err error }

func (s *failingConsentStore) Write(ctx context.Context, id string, message *messages.Message[*messages.ConsentResponse]) error {
	return s.err
}

func (s *failingConsentStore) Read(ctx context.Context, id string) (*messages.Message[*messages.ConsentResponse], error) {
	return nil, nil
}

func (s *failingConsentStore) Delete(ctx context.Context, id string) error { return nil }

// TestInteractionServiceDenyAuthorizationStoresAccessDenied verifies a refusal is
// written under the same subject+parameters key GrantConsent uses, carrying
// AccessDenied and no consented scopes, so the authorize callback answers the
// client with access_denied instead of re-entering the consent page.
func TestInteractionServiceDenyAuthorizationStoresAccessDenied(t *testing.T) {
	t.Parallel()

	store := &recordingConsentStore{}
	clock := newSessionStateClock()
	svc := &InteractionService{consent: NewConsentService(nil, nil), consentStore: store, clock: clock}

	parameters := url.Values{"client_id": {"client"}, "scope": {"openid profile"}}
	if err := svc.DenyAuthorization(context.Background(), consentRequestWithParameters(parameters), "alice"); err != nil {
		t.Fatalf("DenyAuthorization: %v", err)
	}
	if store.writes != 1 {
		t.Fatalf("writes = %d, want 1", store.writes)
	}
	if want := storage.ConsentMessageKey("alice", parameters); store.key != want {
		t.Fatalf("stored key = %q, want %q", store.key, want)
	}
	if store.message == nil || store.message.Data == nil {
		t.Fatalf("stored message does not carry a consent response")
	}
	response := store.message.Data
	if response.Error == nil || *response.Error != messages.AccessDenied {
		t.Fatalf("response.Error = %v, want AccessDenied", response.Error)
	}
	if len(response.ScopesValuesConsented) != 0 {
		t.Fatalf("ScopesValuesConsented = %v, want empty", response.ScopesValuesConsented)
	}
	if response.Granted() {
		t.Fatalf("denied response reports Granted")
	}
	if want := clock.Now().Unix(); store.message.Created != want {
		t.Fatalf("message.Created = %d, want %d", store.message.Created, want)
	}
}

// TestInteractionServiceDenyAuthorizationFallsBackToSessionSubject verifies an
// empty subject resolves from the session, matching GrantConsent's key.
func TestInteractionServiceDenyAuthorizationFallsBackToSessionSubject(t *testing.T) {
	t.Parallel()

	store := &recordingConsentStore{}
	svc := &InteractionService{
		consent:      NewConsentService(nil, nil),
		consentStore: store,
		clock:        newSessionStateClock(),
		user:         &subjectOnlySession{user: principalWithSubject("bob")},
	}

	parameters := url.Values{"client_id": {"client"}}
	if err := svc.DenyAuthorization(context.Background(), consentRequestWithParameters(parameters), ""); err != nil {
		t.Fatalf("DenyAuthorization: %v", err)
	}
	if want := storage.ConsentMessageKey("bob", parameters); store.key != want {
		t.Fatalf("stored key = %q, want %q", store.key, want)
	}
}

// TestInteractionServiceDenyAuthorizationWithoutStoreDoesNotFail verifies the
// degraded wiring (no consent store or no request) delegates without writing.
func TestInteractionServiceDenyAuthorizationWithoutStoreDoesNotFail(t *testing.T) {
	t.Parallel()

	t.Run("nil store", func(t *testing.T) {
		t.Parallel()
		svc := &InteractionService{consent: NewConsentService(nil, nil)}
		if err := svc.DenyAuthorization(context.Background(), consentRequestWithParameters(url.Values{}), "alice"); err != nil {
			t.Fatalf("DenyAuthorization: %v", err)
		}
	})
	t.Run("nil request", func(t *testing.T) {
		t.Parallel()
		store := &recordingConsentStore{}
		svc := &InteractionService{consent: NewConsentService(nil, nil), consentStore: store}
		if err := svc.DenyAuthorization(context.Background(), nil, "alice"); err != nil {
			t.Fatalf("DenyAuthorization: %v", err)
		}
		if store.writes != 0 {
			t.Fatalf("writes = %d, want 0", store.writes)
		}
	})
}

// TestInteractionServiceDenyAuthorizationPropagatesStoreError verifies a store
// write failure is returned unchanged to the host.
func TestInteractionServiceDenyAuthorizationPropagatesStoreError(t *testing.T) {
	t.Parallel()

	want := errors.New("store unavailable")
	svc := &InteractionService{consent: NewConsentService(nil, nil), consentStore: &failingConsentStore{err: want}}
	err := svc.DenyAuthorization(context.Background(), consentRequestWithParameters(url.Values{"client_id": {"client"}}), "alice")
	if !errors.Is(err, want) {
		t.Fatalf("DenyAuthorization error = %v, want %v", err, want)
	}
}

// TestInteractionServiceGetAuthorizationContextWithoutParser verifies the
// unwired-parser form degrades to an empty context instead of panicking.
func TestInteractionServiceGetAuthorizationContextWithoutParser(t *testing.T) {
	t.Parallel()

	svc := &InteractionService{consent: NewConsentService(nil, nil)}
	request, err := svc.GetAuthorizationContext(context.Background(), "/authorize/callback?client_id=client")
	if err != nil {
		t.Fatalf("GetAuthorizationContext: %v", err)
	}
	if request != nil {
		t.Fatalf("request = %+v, want nil without a parser", request)
	}
}

// fixedLogoutStore returns a fixed logout message for any handle, written at
// created, or at the time of fixedClock when created is zero.
type fixedLogoutStore struct {
	message *messages.LogoutMessage
	created int64
}

func (s fixedLogoutStore) Write(ctx context.Context, message *messages.Message[*messages.LogoutMessage]) (string, error) {
	return "", nil
}

func (s fixedLogoutStore) Read(ctx context.Context, handle string) (*messages.Message[*messages.LogoutMessage], error) {
	created := s.created
	if created == 0 {
		created = fixedClock{}.Now().Unix()
	}
	return messages.NewMessageWithCreated(s.message, created), nil
}

// scriptedNotificationStore returns a configured handle/error from Write and
// counts invocations.
type scriptedNotificationStore struct {
	handle string
	err    error
	writes int
}

func (s *scriptedNotificationStore) Write(ctx context.Context, message *messages.Message[*contexts.LogoutNotificationContext]) (string, error) {
	s.writes++
	return s.handle, s.err
}

func (s *scriptedNotificationStore) Read(ctx context.Context, handle string) (*messages.Message[*contexts.LogoutNotificationContext], error) {
	return nil, nil
}

// fixedServerUrls is a ServerUrls fake with a fixed base URL.
type fixedServerUrls struct{ base string }

func (u fixedServerUrls) Origin() string                       { return u.base }
func (u fixedServerUrls) BasePath() string                     { return "" }
func (u fixedServerUrls) BaseUrl() string                      { return u.base }
func (u fixedServerUrls) GetWicketRelativeUrl(p string) string { return u.base + p }

// TestInteractionServiceGetLogoutContextSignOutIframe covers the front-channel
// iframe URL outcomes, including a store that violates its contract by
// returning an empty handle without an error.
func TestInteractionServiceGetLogoutContextSignOutIframe(t *testing.T) {
	storeErr := errors.New("store down")
	withSession := &messages.LogoutMessage{SubjectId: "alice", SessionId: "sid", ClientIds: []string{"client"}}
	cases := []struct {
		name       string
		message    *messages.LogoutMessage
		handle     string
		err        error
		wantURL    string
		wantErr    bool
		wantErrIs  error
		wantErrSub string
		wantWrites int
	}{
		{name: "normal handle", message: withSession, handle: "h1", wantURL: "https://idp.example/connect/endsession/callback?endSessionId=h1", wantWrites: 1},
		{name: "empty handle", message: withSession, handle: "", wantErr: true, wantErrSub: "empty handle", wantWrites: 1},
		{name: "write error", message: withSession, err: storeErr, wantErr: true, wantErrIs: storeErr, wantWrites: 1},
		{name: "no front-channel work", message: &messages.LogoutMessage{SubjectId: "alice", ClientIds: []string{"client"}}, handle: "h1", wantWrites: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			notifications := &scriptedNotificationStore{handle: tc.handle, err: tc.err}
			service := &InteractionService{
				logout:        fixedLogoutStore{message: tc.message},
				clock:         fixedClock{},
				urls:          fixedServerUrls{base: "https://idp.example/"},
				notifications: notifications,
			}

			request, err := service.GetLogoutContext(context.Background(), "logout-id")

			if notifications.writes != tc.wantWrites {
				t.Fatalf("notification writes = %d, want %d", notifications.writes, tc.wantWrites)
			}
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got request %+v", request)
				}
				if request != nil {
					t.Fatalf("expected nil request on error, got %+v", request)
				}
				if !strings.Contains(err.Error(), "end-session notification") {
					t.Fatalf("error %q lacks end-session notification context", err)
				}
				if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error %q does not contain %q", err, tc.wantErrSub)
				}
				if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantErrIs)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if request == nil {
				t.Fatal("expected request, got nil")
			}
			if request.SignOutIFrameUrl != tc.wantURL {
				t.Fatalf("SignOutIFrameUrl = %q, want %q", request.SignOutIFrameUrl, tc.wantURL)
			}
		})
	}
}
