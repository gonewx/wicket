// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"context"
	"log/slog"
	urlpkg "net/url"
	"strings"

	"github.com/gonewx/wicket"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
	sessionpkg "github.com/gonewx/wicket/session"
	storage "github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

// LogoutNotificationService Default implementation of logout notification service.
type LogoutNotificationService struct {
	clientStore       storage.ClientStore
	issuerNameService services.IssuerNameService
	sessions          sessionpkg.Store
	clock             services.SystemClock
	options           *config_options.WicketOptions
	logger            *slog.Logger
}

// NewLogoutNotificationService builds the default logout notification
// service. Nil options, or server-side sessions not enabled, build no
// front-channel URL; a nil clock skips the session expiry check; a nil session
// store with server-side sessions enabled builds no front-channel URL and logs
// a warning on every callback.
func NewLogoutNotificationService(
	clientStore storage.ClientStore,
	issuerNameService services.IssuerNameService,
	sessions sessionpkg.Store,
	clock services.SystemClock,
	options *config_options.WicketOptions,
	logger *slog.Logger,
) *LogoutNotificationService {
	return &LogoutNotificationService{
		clientStore:       clientStore,
		issuerNameService: issuerNameService,
		sessions:          sessions,
		clock:             clock,
		options:           options,
		logger:            logger,
	}
}

// GetFrontChannelLogoutNotificationsUrls Builds the URLs needed for front-channel logout notification.
// The URLs are built only from a logout context verified against the session
// store, with the same rules as back-channel logout: server-side sessions must
// be enabled, the session must exist and be current, a subject named by the
// context must be the session's subject, and only clients recorded for the
// session are notified. A context that fails the check, or a session that
// cannot be read, yields no URL and no error; the failure is logged. This is
// the same session check (same function and rules) back-channel delivery
// runs; back-channel delivery additionally requires the check-session
// endpoint and the 300 second context age bound, so the two can differ.
func (s *LogoutNotificationService) GetFrontChannelLogoutNotificationsUrls(ctx context.Context, notification *contexts.LogoutNotificationContext) ([]string, error) {
	frontChannelUrls := make([]string, 0)
	if notification == nil || !s.serverSideSessionsEnabled() {
		s.log().Debug("No client front-channel logout URLs")
		return frontChannelUrls, nil
	}
	verified, ok := verifyLogoutContext(ctx, s.sessions, s.clock, s.log(), "front-channel logout", notification)
	if !ok {
		return frontChannelUrls, nil
	}
	notification = verified

	for _, clientId := range notification.ClientIds {
		client := s.findClient(ctx, clientId)
		if client == nil {
			continue
		}

		if client.FrontChannelLogoutUri == "" {
			continue
		}

		url, err := urlpkg.Parse(client.FrontChannelLogoutUri)
		if err != nil {
			s.log().Debug("FrontChannelLogoutUri parse fail", slog.String("FrontChannelLogoutUri", client.FrontChannelLogoutUri))
			continue
		}

		q := url.Query()

		// add session id if required
		if client.ProtocolType == wicket.ProtocolTypesOpenIdConnect {
			if client.FrontChannelLogoutSessionRequired {
				q.Set(wicket.EndSessionRequestSid, notification.SessionId)
				q.Set(wicket.EndSessionRequestIssuer, s.issuerNameService.GetCurrent())
				url.RawQuery = q.Encode()
			}
		} else {
			if client.ProtocolType == wicket.ProtocolTypesSaml2p {
				q.Set(wicket.ProtocolSignOutLogoutUriParameterName, wicket.ProtocolSignOutLogoutUriParameterValue)
				url.RawQuery = q.Encode()
			}
		}

		frontChannelUrls = append(frontChannelUrls, url.String())
	}

	if len(frontChannelUrls) > 0 {
		msg := strings.Join(frontChannelUrls, ", ")
		s.log().Debug("Client front-channel logout URLs", slog.String("msg", msg))
	} else {
		s.log().Debug("No client front-channel logout URLs")

	}
	return frontChannelUrls, nil
}

// GetBackchannelLogoutNotifications Builds the http back-channel logout request data for the collection of clients.
func (s *LogoutNotificationService) GetBackchannelLogoutNotifications(ctx context.Context, notification *contexts.LogoutNotificationContext) ([]*services.BackchannelLogoutRequest, error) {
	backChannelLogouts := make([]*services.BackchannelLogoutRequest, 0)
	for _, clientId := range notification.ClientIds {
		client := s.findClient(ctx, clientId)
		if client == nil {
			continue
		}

		if client.BackChannelLogoutUri == "" {
			continue
		}

		back := &services.BackchannelLogoutRequest{
			ClientId:          clientId,
			LogoutUri:         client.BackChannelLogoutUri,
			SubjectId:         notification.SubjectId,
			SessionId:         notification.SessionId,
			SessionIdRequired: client.BackChannelLogoutSessionRequired,
			Issuer:            notification.Issuer,
		}

		backChannelLogouts = append(backChannelLogouts, back)
	}

	if len(backChannelLogouts) > 0 {
		msg := strings.Join(utils.Select(backChannelLogouts, func(x *services.BackchannelLogoutRequest) string { return x.LogoutUri }), ", ")
		s.log().Debug("Client back-channel logout URLs", slog.String("msg", msg))
	} else {
		s.log().Debug("No Client back-channel logout URLs")

	}

	return backChannelLogouts, nil
}

// findClient returns the client to notify, or nil to skip it. A client that is
// unknown, disabled or invalid is skipped silently; one the store failed to
// read is skipped with a warning, since it misses its notification.
func (s *LogoutNotificationService) findClient(ctx context.Context, clientId string) *storage_models.Client {
	client, err := extensions.FindEnabledClientById(ctx, s.clientStore, clientId)
	if err != nil {
		if !extensions.IsClientRejected(err) {
			s.log().Warn("logout notification: skipped a client that cannot be read", slog.String("clientId", clientId), storeerr.Attr(err))
		}
		return nil
	}
	return client
}

// serverSideSessionsEnabled reports whether server-side sessions record the
// clients a session signed in to, which front-channel logout relies on.
func (s *LogoutNotificationService) serverSideSessionsEnabled() bool {
	return s.options != nil && s.options.ServerSideSessions != nil && s.options.ServerSideSessions.Enabled
}

func (s *LogoutNotificationService) log() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return slog.Default()
}
