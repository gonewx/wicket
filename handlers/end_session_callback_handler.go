// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
)

// endSessionNotificationMaxAge bounds how long after the logout context was
// published a callback load still triggers back-channel logout delivery and
// the revocation of the session's online refresh tokens, so a replayed
// callback address stops acting on the session.
const endSessionNotificationMaxAge = 300 * time.Second

// OnlineRefreshTokenRevoker removes the online refresh tokens (those whose
// scopes do not hold offline_access) of the browser session a logout context
// names, once the context has been checked against that session. A failure
// is logged by the implementation and returned; the caller does not log it
// again.
type OnlineRefreshTokenRevoker interface {
	RevokeOnlineRefreshTokens(ctx context.Context, logout *contexts.LogoutNotificationContext) error
}

// EndSessionCallbackHandler renders the front-channel logout iframes after
// logout and, from the same logout context, revokes the online refresh
// tokens of the session when a revoker is set and triggers back-channel
// logout delivery to the relying parties that registered for it. The page is
// sent after the revocation and before the delivery.
type EndSessionCallbackHandler struct {
	requestValidator  validators.EndSessionRequestValidator
	backChannelLogout services.BackchannelLogoutService
	notifications     storage.MessageStore[contexts.LogoutNotificationContext]
	clock             services.SystemClock
	options           *config_options.WicketOptions
	logger            *slog.Logger
	refreshRevoker    OnlineRefreshTokenRevoker
}

func NewEndSessionCallbackHandler(
	requestValidator validators.EndSessionRequestValidator,
	backChannelLogout services.BackchannelLogoutService,
	notifications storage.MessageStore[contexts.LogoutNotificationContext],
	clock services.SystemClock,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *EndSessionCallbackHandler {
	return &EndSessionCallbackHandler{
		requestValidator:  requestValidator,
		backChannelLogout: backChannelLogout,
		notifications:     notifications,
		clock:             clock,
		options:           options,
		logger:            logger,
	}
}

// SetOnlineRefreshTokenRevoker installs the revoker the callback hands the
// logout context to before back-channel delivery. Nil, the default, revokes
// nothing.
func (h *EndSessionCallbackHandler) SetOnlineRefreshTokenRevoker(revoker OnlineRefreshTokenRevoker) {
	h.refreshRevoker = revoker
}

func (h *EndSessionCallbackHandler) Process(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet {
		return results.NewMethodNotAllowedResult(http.MethodGet).Execute(w, r)
	}
	if !h.options.Endpoints.EnableEndSessionEndpoint {
		return results.NewStatusCodeResult(http.StatusNotFound).Execute(w, r)
	}

	validationResult, err := h.requestValidator.ValidateCallback(r.Context(), r.URL.Query())
	if err != nil {
		return fmt.Errorf("validate end-session callback: %w", err)
	}
	if validationResult.Error != nil {
		return results.NewBadRequestResult(validationResult.Error, validationResult.Description).Execute(w, r)
	}

	logout := h.readLogoutContext(r)
	if logout != nil && h.refreshRevoker != nil {
		// The revoker logs its own failure; the page is rendered regardless.
		_ = h.refreshRevoker.RevokeOnlineRefreshTokens(r.Context(), logout)
	}

	page := results.NewEndSessionCallbackResult(validationResult)
	if logout == nil || h.backChannelLogout == nil {
		return page.Execute(w, r)
	}
	// Deferred, so that a page that cannot be written does not keep the
	// relying parties from being notified. The handler returns only after the
	// delivery: it uses services of the request scope.
	defer h.deliverBackChannelLogout(logout)
	if err := page.Execute(w, r); err != nil {
		return err
	}
	h.flushPage(w)
	return nil
}

// readLogoutContext reads the logout context behind the callback handle once.
// It returns nil when there is nothing to act on: neither a revoker nor a
// back-channel service is set, or the context is missing, too old or cannot
// be read, which is logged. The front-channel page is rendered anyway.
func (h *EndSessionCallbackHandler) readLogoutContext(r *http.Request) *contexts.LogoutNotificationContext {
	if h.refreshRevoker == nil && h.backChannelLogout == nil {
		return nil
	}
	if h.notifications == nil || h.clock == nil {
		return nil
	}
	message, err := h.notifications.Read(r.Context(), r.URL.Query().Get(wicket.UIConstantsDefaultRoutePathParamsEndSessionCallback))
	if err != nil {
		h.log().Warn("end-session callback: cannot read logout context", storeerr.Attr(err))
		return nil
	}
	if message == nil || message.Data == nil {
		return nil
	}
	if time.Unix(message.Created, 0).Before(h.clock.Now().Add(-endSessionNotificationMaxAge)) {
		h.log().Debug("end-session callback: logout context too old, refresh token revocation and back-channel logout skipped")
		return nil
	}
	return message.Data
}

// flushPage sends the page to the browser before the back-channel delivery,
// which may take seconds, so that the front-channel iframes load meanwhile.
// Without support for flushing the page arrives after the delivery. A failure
// changes nothing else: the page is written, and the delivery still runs.
func (h *EndSessionCallbackHandler) flushPage(w http.ResponseWriter) {
	if err := http.NewResponseController(w).Flush(); err != nil {
		h.log().Debug("end-session callback: page not sent before back-channel logout", slog.Any("error", err))
	}
}

// deliverBackChannelLogout hands logout to the back-channel logout service. A
// failure is logged and does not reach the browser.
func (h *EndSessionCallbackHandler) deliverBackChannelLogout(logout *contexts.LogoutNotificationContext) {
	if err := h.backChannelLogout.SendLogoutNotificationsAsync(logout); err != nil {
		h.log().Warn("end-session callback: back-channel logout failed", storeerr.ErrorAttr(err))
	}
}

func (h *EndSessionCallbackHandler) log() *slog.Logger {
	if h.logger != nil {
		return h.logger
	}
	return slog.Default()
}
