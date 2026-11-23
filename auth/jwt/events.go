// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package jwt

// Events allows subscribing to events raised during JWT bearer authentication.
type Events struct {
	// OnAuthenticationFailed is invoked when every validator that could read the
	// bearer token rejected it. FailedContext.Error carries the last validation
	// error; the handler fails with it unless the event sets a Result or returns
	// an error.
	OnAuthenticationFailed func(ctx *FailedContext) error

	// OnForbidden is invoked if authorization fails and results in a Forbidden
	// response. Calling ForbiddenContext.HandleResponse leaves the response to
	// the application.
	OnForbidden func(ctx *ForbiddenContext) error

	// OnMessageReceived is invoked when a protocol message is first received. The
	// application may supply the token from another location, or set a Result to
	// end authentication.
	OnMessageReceived func(ctx *MessageReceivedContext) error

	// OnTokenValidated is invoked after the security token has passed validation
	// and a ClaimsPrincipal has been generated. Returning an error fails the
	// authentication with that error.
	OnTokenValidated func(ctx *TokenValidatedContext) error

	// OnChallenge is invoked before a challenge is sent back to the caller.
	// Calling ChallengeContext.HandleResponse leaves the response to the
	// application. While Options.DPoP is set the description fields of the
	// context have no effect on the DPoP challenge. ChallengeContext.Error is
	// set only when the challenge consults the authentication
	// (RejectDPoPBoundBearerTokens, IncludeBearerChallenge with
	// IncludeErrorDetails, or DPoP set), nil otherwise.
	OnChallenge func(ctx *ChallengeContext) error
}

func NewEvents() *Events {
	return &Events{
		OnAuthenticationFailed: func(ctx *FailedContext) error { return nil },
		OnForbidden:            func(ctx *ForbiddenContext) error { return nil },
		OnMessageReceived:      func(ctx *MessageReceivedContext) error { return nil },
		OnTokenValidated:       func(ctx *TokenValidatedContext) error { return nil },
		OnChallenge:            func(ctx *ChallengeContext) error { return nil },
	}
}

// ValidatePrincipal invokes OnAuthenticationFailed: it is raised when bearer
// token validation fails. The name is kept for compatibility.
func (e *Events) ValidatePrincipal(ctx *FailedContext) error {
	if e.OnAuthenticationFailed == nil {
		return nil
	}
	return e.OnAuthenticationFailed(ctx)
}

// Forbidden invokes OnForbidden: authorization failed and results in a Forbidden response.
func (e *Events) Forbidden(ctx *ForbiddenContext) error {
	if e.OnForbidden == nil {
		return nil
	}
	return e.OnForbidden(ctx)
}

// MessageReceived invokes OnMessageReceived when a protocol message is first received.
func (e *Events) MessageReceived(ctx *MessageReceivedContext) error {
	if e.OnMessageReceived == nil {
		return nil
	}
	return e.OnMessageReceived(ctx)
}

// TokenValidated invokes OnTokenValidated after the security token has passed validation.
func (e *Events) TokenValidated(ctx *TokenValidatedContext) error {
	if e.OnTokenValidated == nil {
		return nil
	}
	return e.OnTokenValidated(ctx)
}

// Challenge invokes OnChallenge before a challenge is sent back to the caller.
func (e *Events) Challenge(ctx *ChallengeContext) error {
	if e.OnChallenge == nil {
		return nil
	}
	return e.OnChallenge(ctx)
}
