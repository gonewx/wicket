// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"log/slog"
	"strings"
)

// The validated request models carry the raw request parameters, the resolved
// client with its hashed secrets, the parsed client credential, and grant
// artifacts such as authorization code and refresh token handles. Each type
// below renders only an explicit allowlist of non-credential fields when it is
// handed to slog directly, so logging a request no longer reflects over those
// fields. The methods use value receivers, so values and non-nil pointers
// resolve through them; a typed-nil pointer panics on the implicit dereference,
// which slog recovers as a "LogValue panicked" value without exposing fields.

var (
	_ slog.LogValuer = ValidatedRequest{}
	_ slog.LogValuer = ValidatedAuthorizeRequest{}
	_ slog.LogValuer = ValidatedTokenRequest{}
	_ slog.LogValuer = ValidatedEndSessionRequest{}
	_ slog.LogValuer = ValidatedDeviceAuthorizationRequest{}
)

// clientIdOf returns the client id of an embedded request, tolerating a nil
// pointer and falling back to the resolved client when ClientId is unset.
func clientIdOf(r *ValidatedRequest) string {
	if r == nil {
		return ""
	}
	if r.ClientId != "" {
		return r.ClientId
	}
	if r.Client != nil {
		return r.Client.ClientId
	}
	return ""
}

// LogValue renders only the client id.
func (r ValidatedRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", clientIdOf(&r)),
	)
}

// LogValue renders the client id and the non-credential protocol parameters.
func (r ValidatedAuthorizeRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", clientIdOf(r.ValidatedRequest)),
		slog.String("response_type", r.ResponseType),
		slog.String("response_mode", r.ResponseMode),
		slog.String("redirect_uri", r.RedirectUri),
		slog.String("scope", strings.Join(r.RequestedScopes, " ")),
	)
}

// LogValue renders the client id, grant type and requested scopes.
func (r ValidatedTokenRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", clientIdOf(r.ValidatedRequest)),
		slog.String("grant_type", r.GrantType),
		slog.String("scope", strings.Join(r.RequestedScopes, " ")),
	)
}

// LogValue renders the client id and whether a post-logout redirect URI is set.
func (r ValidatedEndSessionRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", clientIdOf(r.ValidatedRequest)),
		slog.Bool("has_post_logout_redirect_uri", r.PostLogOutUri != ""),
	)
}

// LogValue renders the client id and requested scopes.
func (r ValidatedDeviceAuthorizationRequest) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", clientIdOf(r.ValidatedRequest)),
		slog.String("scope", strings.Join(r.RequestedScopes, " ")),
	)
}
