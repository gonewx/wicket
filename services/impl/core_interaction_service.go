// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/url"
	"strings"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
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
	// checks is set by SetLogoutContextChecks.
	checks LogoutContextChecks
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

// GetLogoutContext describes the sign-out the logout page of the host is
// about to carry out. It returns without a confirmation being due
// (LogoutRequest.ShowSignoutPrompt) only when the request has a signed-in
// user, the logout message names that user and that session, its client is
// still valid and the message cannot be forged. Whatever cannot be verified
// makes the page ask or leaves the redirect out; it never prevents the
// sign-out.
//
// While server-side sessions or the check session endpoint are off, identity
// tokens carry no sid and only the user is compared: an earlier identity token
// of the same user still signs out without a confirmation.
//
// The sign-out iframe covers the current session of the signed-in user,
// whatever the logout message says. Without a signed-in user it covers the
// session the message names.
//
// An error can come with a context the page can go on with. The context is
// nil only when the notification could not be written.
func (s *InteractionService) GetLogoutContext(ctx context.Context, logoutId string) (*messages.LogoutRequest, error) {
	browser := s.browserSession()
	logout, readErr := s.readLogoutMessage(ctx, logoutId)
	if logout != nil && !browser.matches(logout) {
		logout = nil
	}

	notification, err := s.logoutNotification(ctx, browser, logout)
	if err != nil {
		return messages.NewLogoutRequest("", nil), joinErrors(readErr, err)
	}
	iframeUrl, err := s.signOutIframeUrl(ctx, notification)
	if err != nil {
		return nil, joinErrors(readErr, err)
	}

	request := messages.NewLogoutRequest(iframeUrl, s.verifyLogoutMessage(ctx, browser, logout))
	request.SubjectId, request.SessionId, request.ClientIds = "", "", nil
	if notification != nil {
		request.SubjectId, request.SessionId, request.ClientIds = notification.SubjectId, notification.SessionId, notification.ClientIds
	}
	return request, readErr
}

// joinErrors joins the failures of one call and leaves a single one as it is.
func joinErrors(first, second error) error {
	if first == nil {
		return second
	}
	return errors.Join(first, second)
}

// browserSession is what the current request shows of its user.
type browserSession struct {
	// subjectId is the signed-in user, empty without one.
	subjectId string
	// sessionId is the session of the request: the restored one, or else the
	// one the session cookie names, which is only good for comparing.
	sessionId string
	// restored reports that sessionId is the restored session.
	restored bool
}

func (s *InteractionService) browserSession() browserSession {
	var browser browserSession
	if s.user == nil {
		return browser
	}
	if user := s.user.GetUser(); user != nil && extensions.ClaimsPrincipalIsAuthenticated(user) {
		browser.subjectId = extensions.GetSubjectIdFromPrincipal(user)
	}
	if !browser.signedIn() {
		return browser
	}
	browser.sessionId = s.user.GetSessionId()
	browser.restored = browser.sessionId != ""
	if !browser.restored {
		// Optional: a host's own user session need not have it.
		if named, ok := s.user.(interface{ RequestSessionId() string }); ok {
			browser.sessionId = named.RequestSessionId()
		}
	}
	return browser
}

func (b browserSession) signedIn() bool { return b.subjectId != "" }

// matches reports whether logout may be used in this browser: without a
// signed-in user there is nothing to compare.
func (b browserSession) matches(logout *messages.LogoutMessage) bool {
	if !b.signedIn() {
		return true
	}
	if logout.SubjectId != b.subjectId {
		return false
	}
	return logout.SessionId == "" || b.sessionId == "" || logout.SessionId == b.sessionId
}

// confirms reports whether logout, which matches, was requested for the very
// session of the signed-in user, so that the user need not be asked. A
// message whose session the request no longer has does not, nor does an
// id_token_hint of another session.
func (b browserSession) confirms(logout *messages.LogoutMessage) bool {
	if !b.signedIn() || (logout.SessionId != "" && b.sessionId == "") {
		return false
	}
	hint, recorded := logout.Parameters[messages.LogoutHintSessionParameter]
	if !recorded {
		return true
	}
	return len(hint) == 1 && hint[0] != "" && hint[0] == b.sessionId
}

const (
	// logoutMessageLifetime is how long a logout message can be used: long
	// enough for a user who hesitates on the confirmation page.
	logoutMessageLifetime = 15 * time.Minute
	// logoutMessageClockSkew is how far the clock of the instance that wrote
	// a logout message may be ahead; a message from further ahead is invalid.
	logoutMessageClockSkew = time.Minute
)

// readLogoutMessage returns the logout message of logoutId, or nil when there
// is none that can be used: no handle, an empty message, as one of another
// type reads, or one that is too old or from the future.
func (s *InteractionService) readLogoutMessage(ctx context.Context, logoutId string) (*messages.LogoutMessage, error) {
	if s.logout == nil || logoutId == "" {
		return nil, nil
	}
	message, err := s.logout.Read(ctx, logoutId)
	if err != nil {
		return nil, storeerr.Wrap("read logout message", err)
	}
	if message == nil || message.Data == nil || !message.Data.ContainsPayload() || s.clock == nil {
		return nil, nil
	}
	age := s.clock.Now().Unix() - message.Created
	if age > int64(logoutMessageLifetime/time.Second) || age <= -int64(logoutMessageClockSkew/time.Second) {
		return nil, nil
	}
	return message.Data, nil
}

// logoutNotification returns the session whose relying parties the sign-out
// notifies, or nil when there is none. It is one of these, in this order: the
// current session, the session this request just ended, and the snapshot in
// the logout message. With a signed-in user the snapshot counts only when it
// is of the session of the request.
func (s *InteractionService) logoutNotification(ctx context.Context, browser browserSession, logout *messages.LogoutMessage) (*contexts.LogoutNotificationContext, error) {
	var notification *contexts.LogoutNotificationContext
	if browser.restored {
		clients, err := s.user.GetClientList()
		if err != nil {
			return nil, storeerr.Wrap("read session clients", err)
		}
		notification = &contexts.LogoutNotificationContext{SubjectId: browser.subjectId, SessionId: browser.sessionId, ClientIds: clients}
	} else if ended := s.endedSession(ctx, browser); ended != nil {
		notification = &contexts.LogoutNotificationContext{SubjectId: ended.SubjectID, SessionId: ended.SessionID, ClientIds: ended.ClientIDs}
	} else if logout != nil && (!browser.signedIn() || logout.SessionId == browser.sessionId) {
		notification = &contexts.LogoutNotificationContext{SubjectId: logout.SubjectId, SessionId: logout.SessionId, ClientIds: logout.ClientIds}
		if !browser.signedIn() && logout.SessionId == "" && s.checks.ServerSideSessions && s.checks.Logger != nil {
			s.checks.Logger.Info("logout context: nobody is signed in and the logout request names no session; relying parties may not be notified. "+
				"Call GetLogoutContext before SignOut", slog.String("clientId", logout.ClientId))
		}
	}
	if notification == nil || notification.SessionId == "" || len(notification.ClientIds) == 0 {
		return nil, nil
	}
	return notification, nil
}

// endedSession returns the session the request ended before it asked for the
// logout context, when the user session can tell.
func (s *InteractionService) endedSession(ctx context.Context, browser browserSession) *sessionpkg.Record {
	if !browser.signedIn() {
		return nil
	}
	if ending, ok := s.user.(interface {
		EndedSession(ctx context.Context) *sessionpkg.Record
	}); ok {
		return ending.EndedSession(ctx)
	}
	return nil
}

// LogoutContextChecks is what GetLogoutContext verifies a logout message
// with. Without it the user is always asked and no redirect is returned.
type LogoutContextChecks struct {
	// Clients looks up the client that asked for the sign-out.
	Clients storage.ClientStore
	// RedirectUris checks the post logout redirect URI against that client.
	RedirectUris validators.RedirectUriValidator
	// MessagesProtected states that message handles cannot be forged. While
	// it is false the user is always asked.
	MessagesProtected bool
	// ServerSideSessions states that server-side sessions are enabled, so
	// that a logout request is expected to name a session.
	ServerSideSessions bool
	// Logger is optional.
	Logger *slog.Logger
}

// SetLogoutContextChecks sets what GetLogoutContext verifies a logout message
// with. It must be called before the service is used.
func (s *InteractionService) SetLogoutContextChecks(checks LogoutContextChecks) {
	s.checks = checks
}

// verifyLogoutMessage returns what the host may see of logout, as a copy: the
// client by the name it is registered with, the redirect when the client has
// registered it, with the state added, and the client identifier only when
// the user need not be asked.
func (s *InteractionService) verifyLogoutMessage(ctx context.Context, browser browserSession, logout *messages.LogoutMessage) *messages.LogoutMessage {
	if logout == nil {
		return nil
	}
	verified := *logout
	verified.ClientId, verified.ClientName, verified.PostLogoutRedirectUri = "", "", ""
	verified.Parameters = maps.Clone(logout.Parameters)
	delete(verified.Parameters, wicket.EndSessionRequestState)
	delete(verified.Parameters, messages.LogoutHintSessionParameter)

	client := s.logoutClient(ctx, logout.ClientId)
	if client == nil {
		return &verified
	}
	verified.ClientName = client.ClientName
	if s.checks.MessagesProtected && browser.confirms(logout) {
		verified.ClientId = client.ClientId
	}
	redirect := logout.PostLogoutRedirectUri
	if redirect != "" && s.checks.RedirectUris != nil && s.checks.RedirectUris.IsPostLogoutRedirectUriValid(redirect, client) {
		if state := url.Values(logout.Parameters).Get(wicket.EndSessionRequestState); state != "" {
			redirect = utils.AddQuery(redirect, wicket.EndSessionRequestState, state)
		}
		verified.PostLogoutRedirectUri = redirect
	}
	return &verified
}

// logoutClient returns the enabled client clientId, or nil when there is none.
// A failure to read the store is logged with the error type only and must not
// keep the user from signing out.
func (s *InteractionService) logoutClient(ctx context.Context, clientId string) *storage_models.Client {
	if s.checks.Clients == nil || clientId == "" {
		return nil
	}
	client, err := extensions.FindEnabledClientById(ctx, s.checks.Clients, clientId)
	if err != nil {
		if !extensions.IsClientRejected(err) && s.checks.Logger != nil {
			s.checks.Logger.Warn("logout context: cannot load the client; the user is asked and not sent back to it",
				slog.String("clientId", clientId), storeerr.Attr(err))
		}
		return nil
	}
	return client
}

// signOutIframeUrl publishes the front-channel notification context for a
// sign-out and returns the callback iframe address carrying its handle. A
// sign-out without a session or without client participation has no
// front-channel work, so no iframe is offered. A store that reports success
// but yields an empty handle violates the MessageStore contract; that is
// surfaced as an error rather than emitting a callback URL whose empty
// endSessionId would silently drop the front-channel sign-out.
func (s *InteractionService) signOutIframeUrl(ctx context.Context, notification *contexts.LogoutNotificationContext) (string, error) {
	if notification == nil || s.notifications == nil || s.urls == nil {
		return "", nil
	}
	handle, err := s.notifications.Write(ctx, messages.NewMessageWithCreated(notification, s.clock.Now().Unix()))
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
