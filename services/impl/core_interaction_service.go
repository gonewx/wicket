// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/utils"
)

type InteractionService struct {
	consent       services.ConsentService
	logout        storage.MessageStore[messages.LogoutMessage]
	errors        storage.MessageStore[messages.ErrorMessage]
	consentStore  storage.ConsentMessageStore
	user          services.UserSession
	parser        *ReturnUrlParser
	clock         services.SystemClock
	urls          services.ServerUrls
	notifications storage.MessageStore[contexts.LogoutNotificationContext]
}

func NewInteractionService(clock services.SystemClock, logout storage.MessageStore[messages.LogoutMessage], errors storage.MessageStore[messages.ErrorMessage], consentStore storage.ConsentMessageStore, user services.UserSession, parser *ReturnUrlParser, urls services.ServerUrls, notifications storage.MessageStore[contexts.LogoutNotificationContext]) *InteractionService {
	return &InteractionService{
		consent:       NewConsentService(nil, clock),
		logout:        logout,
		errors:        errors,
		consentStore:  consentStore,
		user:          user,
		parser:        parser,
		clock:         clock,
		urls:          urls,
		notifications: notifications,
	}
}

func (s *InteractionService) GetAuthorizationContext(ctx context.Context, returnUrl string) (*messages.AuthorizationRequest, error) {
	if s.parser == nil {
		return nil, nil
	}
	return s.parser.Parse(ctx, returnUrl)
}
func (s *InteractionService) GetLogoutContext(ctx context.Context, logoutId string) (*messages.LogoutRequest, error) {
	if s.logout == nil || logoutId == "" {
		return messages.NewLogoutRequest("", nil), nil
	}
	message, err := s.logout.Read(ctx, logoutId)
	if err != nil || message == nil {
		return messages.NewLogoutRequest("", nil), storeerr.Wrap("read logout message", err)
	}
	iframeUrl, err := s.signOutIframeUrl(ctx, message.Data)
	if err != nil {
		return nil, err
	}
	return messages.NewLogoutRequest(iframeUrl, message.Data), nil
}

// signOutIframeUrl publishes the front-channel notification context for an
// authenticated sign-out and returns the callback iframe address carrying its
// handle. A logout without a session or without client participation has no
// front-channel work, so no iframe is offered. A store that reports success
// but yields an empty handle violates the MessageStore contract; that is
// surfaced as an error rather than emitting a callback URL whose empty
// endSessionId would silently drop the front-channel sign-out.
func (s *InteractionService) signOutIframeUrl(ctx context.Context, logout *messages.LogoutMessage) (string, error) {
	if logout == nil || s.notifications == nil || s.urls == nil {
		return "", nil
	}
	if logout.SessionId == "" || len(logout.ClientIds) == 0 {
		return "", nil
	}

	context := contexts.LogoutNotificationContext{
		SubjectId: logout.SubjectId,
		SessionId: logout.SessionId,
		ClientIds: logout.ClientIds,
	}
	handle, err := s.notifications.Write(ctx, messages.NewMessageWithCreated(&context, s.clock.Now().Unix()))
	if err != nil {
		return "", storeerr.Wrap("write end-session notification", err)
	}
	if handle == "" {
		return "", errors.New("write end-session notification: store returned empty handle")
	}

	callback := strings.TrimRight(s.urls.BaseUrl(), "/") + utils.EnsureLeadingSlash(wicket.ProtocolRoutePathsEndSessionCallback)
	return utils.AddQuery(callback, wicket.UIConstantsDefaultRoutePathParamsEndSessionCallback, handle), nil
}
func (s *InteractionService) GetErrorContext(ctx context.Context, errorId string) (*messages.ErrorMessage, error) {
	if s.errors == nil || errorId == "" {
		return messages.NewErrorMessage(), nil
	}
	message, err := s.errors.Read(ctx, errorId)
	if err != nil || message == nil || message.Data == nil {
		return messages.NewErrorMessage(), storeerr.Wrap("read error message", err)
	}
	return message.Data, nil
}

// GrantConsent records the consent answer under the key the authorize callback
// derives from the subject and the original request parameters, so the callback
// can pick the answer up and complete the flow.
func (s *InteractionService) GrantConsent(ctx context.Context, request *messages.AuthorizationRequest, response *messages.ConsentResponse, subject string) error {
	if s.consentStore == nil || request == nil {
		return s.consent.GrantConsent(request, response, subject)
	}
	return s.recordConsentAnswer(ctx, request, response, subject)
}

// DenyAuthorization records an access_denied answer under the same key GrantConsent
// uses, so the authorize callback finds an explicit refusal and returns
// access_denied to the client instead of re-entering the consent page.
func (s *InteractionService) DenyAuthorization(ctx context.Context, request *messages.AuthorizationRequest, subject string) error {
	if s.consentStore == nil || request == nil {
		return s.consent.DenyAuthorization(request, subject)
	}
	denied := messages.AccessDenied
	return s.recordConsentAnswer(ctx, request, &messages.ConsentResponse{Error: &denied}, subject)
}

// recordConsentAnswer writes a consent answer under the key the authorize callback
// derives from the subject and the original request parameters. An empty subject
// resolves to the current session user. Grant and deny share this path so the key
// derivation and timestamping cannot drift apart.
func (s *InteractionService) recordConsentAnswer(ctx context.Context, request *messages.AuthorizationRequest, response *messages.ConsentResponse, subject string) error {
	subjectId := subject
	if subjectId == "" && s.user != nil {
		subjectId = extensions.GetSubjectIdFromPrincipal(s.user.GetUser())
	}
	parameters := request.OriginalParameters
	if parameters == nil {
		parameters = request.Parameters
	}
	key := storage.ConsentMessageKey(subjectId, parameters)
	message := messages.NewMessage(response)
	if s.clock != nil {
		message.Created = s.clock.Now().Unix()
	}
	err := s.consentStore.Write(ctx, key, message)
	return storeerr.Wrap("write consent answer", err)
}
