// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package services

import (
	"context"
	"errors"
	"time"

	"github.com/gonewx/wicket/claims"
)

// Errors returned by DeviceFlowInteractionService. They are checked in the
// order listed: an unknown user code is reported before an expired one, an
// expired one before one already handled, and only then is an approval
// checked.
var (
	// ErrDeviceFlowUserCodeNotFound reports a user code with no stored
	// device authorization, or one whose client no longer exists or is
	// disabled.
	ErrDeviceFlowUserCodeNotFound = errors.New("device flow user code not found")
	// ErrDeviceFlowUserCodeExpired reports a device authorization past its
	// lifetime.
	ErrDeviceFlowUserCodeExpired = errors.New("device flow user code expired")
	// ErrDeviceFlowUserCodeAlreadyHandled reports a device authorization that
	// was already approved or denied; a user code is handled once. It is
	// also what the losing side of concurrent decisions on one user code
	// receives: of decisions that all read the record as pending, the store's
	// version guard lets exactly one write, and every other one fails with
	// this error.
	ErrDeviceFlowUserCodeAlreadyHandled = errors.New("device flow user code already handled")
	// ErrDeviceFlowInvalidApproval reports an approval without an
	// authenticated subject, without scopes, with a scope that was not
	// requested, or without openid for an OpenID Connect request.
	ErrDeviceFlowInvalidApproval = errors.New("device flow approval is invalid")
)

// DeviceFlowAuthorizationContext describes a pending device authorization
// for the host's verification page.
type DeviceFlowAuthorizationContext struct {
	ClientId        string
	ClientName      string
	RequestedScopes []string
	IsOpenIdRequest bool
	// Expiration is when the device code and its user code expire.
	Expiration time.Time
}

// DeviceFlowInteractionService lets the host's verification page act on a
// user code (RFC 8628 §3.3): read what the device asked for, then approve or
// deny it. Every approval is an explicit decision on the page; no consent is
// remembered between device authorizations.
type DeviceFlowInteractionService interface {
	// GetAuthorizationContext returns the pending device authorization for
	// userCode.
	GetAuthorizationContext(ctx context.Context, userCode string) (*DeviceFlowAuthorizationContext, error)
	// Approve authorizes the device for subject with scopes, a non-empty
	// subset of the requested scopes that includes openid for an OpenID
	// Connect request. subject must carry a sub claim. The issued tokens
	// carry its sub, auth_time, acr and amr, and of its other claims those
	// the approved resources register in UserClaims. sessionId may be empty. With server-side sessions
	// enabled, the client is recorded in that session so that end-session
	// and back-channel logout reach it; when the session is missing, expired
	// or held by another subject, the session id is dropped (the identity
	// token carries no sid) and the approval still succeeds. A session store
	// failure other than session.ErrSessionNotFound fails the approval and
	// the device code is not written; the error's text names only the
	// operation and the Go type of the store's error, not its text, which may
	// repeat the session id, and the error unwraps to the store's error for
	// errors.Is and errors.As. Of concurrent
	// decisions on one user code exactly one is written; an approval that
	// loses fails with ErrDeviceFlowUserCodeAlreadyHandled.
	Approve(ctx context.Context, userCode string, subject *claims.ClaimsPrincipal, sessionId string, scopes []string) error
	// Deny rejects the device authorization; the device's next poll answers
	// access_denied. Of concurrent decisions on one user code exactly one is
	// written; a denial that loses fails with
	// ErrDeviceFlowUserCodeAlreadyHandled.
	Deny(ctx context.Context, userCode string) error
}
