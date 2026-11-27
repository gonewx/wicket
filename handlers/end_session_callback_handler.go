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
// logout delivery to the relying parties that registered for it.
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

	h.actOnLogoutContext(r)

	return results.NewEndSessionCallbackResult(validationResult).Execute(w, r)
}

// actOnLogoutContext reads the logout context behind the callback handle
// once, revokes the session's online refresh tokens through the revoker and
// then hands the context to the back-channel logout service. Nothing here can
// fail the callback: errors are logged and the front-channel page is rendered
// anyway.
func (h *EndSessionCallbackHandler) actOnLogoutContext(r *http.Request) {
	if h.refreshRevoker == nil && h.backChannelLogout == nil {
		return
	}
	if h.notifications == nil || h.clock == nil {
		return
	}
	message, err := h.notifications.Read(r.Context(), r.URL.Query().Get(wicket.UIConstantsDefaultRoutePathParamsEndSessionCallback))
	if err != nil {
		h.log().Warn("end-session callback: cannot read logout context", storeerr.Attr(err))
		return
	}
	if message == nil || message.Data == nil {
		return
	}
	if time.Unix(message.Created, 0).Before(h.clock.Now().Add(-endSessionNotificationMaxAge)) {
		h.log().Debug("end-session callback: logout context too old, refresh token revocation and back-channel logout skipped")
		return
	}
	if h.refreshRevoker != nil {
		// The revoker logs its own failure; the page is rendered regardless.
		_ = h.refreshRevoker.RevokeOnlineRefreshTokens(r.Context(), message.Data)
	}
	if h.backChannelLogout != nil {
		if err := h.backChannelLogout.SendLogoutNotificationsAsync(message.Data); err != nil {
			h.log().Warn("end-session callback: back-channel logout failed", storeerr.ErrorAttr(err))
		}
	}
}

func (h *EndSessionCallbackHandler) log() *slog.Logger {
	if h.logger != nil {
		return h.logger
	}
	return slog.Default()
}
