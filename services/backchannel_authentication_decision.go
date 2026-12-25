// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package services

import (
	"context"
	"errors"

	"github.com/gonewx/wicket/claims"
)

// Errors of BackchannelAuthenticationDecisionService, matched with errors.Is.
// They are checked in the order the service documents. A request that does not
// exist is reported with storage.ErrNotFound.
var (
	// ErrBackchannelAuthenticationRequestSettled reports a request that has
	// already been approved, denied or redeemed.
	ErrBackchannelAuthenticationRequestSettled = errors.New("backchannel authentication request is already settled")
	// ErrBackchannelAuthenticationRequestExpired reports an expired request.
	ErrBackchannelAuthenticationRequestExpired = errors.New("backchannel authentication request has expired")
	// ErrBackchannelAuthenticationSubjectRequired reports an approval that
	// names no user with a sub claim.
	ErrBackchannelAuthenticationSubjectRequired = errors.New("backchannel authentication approval requires a subject")
	// ErrBackchannelAuthenticationScopesInvalid reports an approval whose
	// scopes cannot be granted for the request.
	ErrBackchannelAuthenticationScopesInvalid = errors.New("backchannel authentication approval scopes are invalid")
	// ErrBackchannelAuthenticationDecisionServiceClosed reports a decision
	// made after the container was closed.
	ErrBackchannelAuthenticationDecisionServiceClosed = errors.New("backchannel authentication decision service is closed")
)

// BackchannelAuthenticationDecisionService records the user's decision on a
// pending CIBA request and then notifies a client that uses the ping delivery
// mode. Resolve it from the container.
//
// Both methods report, in this order: a closed container
// (ErrBackchannelAuthenticationDecisionServiceClosed), a request that does not
// exist (storage.ErrNotFound, also when it was removed with the grants of its
// user), one already settled (ErrBackchannelAuthenticationRequestSettled) and
// an expired one (ErrBackchannelAuthenticationRequestExpired). Approve then
// checks the subject and the scopes. None of these writes to the store or
// notifies the client. A concurrent poll is handled by reading the request
// again; when the conflicts do not end, the error wraps
// storage.ErrVersionConflict. Of several concurrent decisions one succeeds.
//
// Once the decision is stored the method returns; the notification is sent in
// the background, at most once and without retries, and does not end with ctx.
// Its failure is logged and changes nothing: the client can still poll. When a
// method returns the error of a store, the decision may have been written
// without a notification; see BackchannelAuthenticationNotificationService for
// how to send one.
type BackchannelAuthenticationDecisionService interface {
	// Approve records that the user approved scopes, a non-empty subset of
	// the requested scopes that includes openid when it was requested. Nil or
	// empty scopes do not mean all of them and are refused; to approve
	// everything, pass the RequestedScopes of the stored request. Tokens carry
	// the approved scopes only, also after a refresh.
	//
	// The requested resources are narrowed to those the approved scopes still
	// reach. When none is left, the approval succeeds without an API audience
	// if the approved scopes belong to no API resource, and is refused with
	// ErrBackchannelAuthenticationScopesInvalid if they belong to one the
	// client did not request.
	//
	// A nil subject keeps the stored one. The default user validator stores a
	// principal that holds sub only, so an ID token then has no auth_time, acr
	// or amr: pass the complete principal of this authentication when clients
	// need them. The host answers for the subject: it may differ from the user
	// the request named, so check that the approving user is the one the hint
	// meant; IsActive is not called here, and a request approved for a disabled
	// user is refused when the client redeems it; and it must not carry a sid,
	// because a CIBA request is not recorded in a session and the client would
	// never receive the logout notification of that session.
	Approve(ctx context.Context, requestID string, subject *claims.ClaimsPrincipal, scopes []string) error
	// Deny records that the user refused or could not be authenticated.
	Deny(ctx context.Context, requestID string) error
}
