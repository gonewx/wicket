// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import "context"

// Admission decides whether a registration request is admitted.
type Admission interface {
	// Admit reports whether a request presenting initialAccessToken, the
	// bearer token of its Authorization header or "" without one, is
	// admitted. An error refuses the request as a server failure.
	Admit(ctx context.Context, initialAccessToken string) (bool, error)
}

// OpenRegistration admits every registration request, with or without an
// initial access token.
func OpenRegistration() Admission {
	return openRegistration{}
}

type openRegistration struct{}

func (openRegistration) Admit(context.Context, string) (bool, error) {
	return true, nil
}

// RequireInitialAccessToken admits a registration request only when it
// presents an initial access token that verify accepts. A request without
// one is refused without calling verify. It panics for a nil verify.
func RequireInitialAccessToken(verify func(ctx context.Context, token string) (bool, error)) Admission {
	if verify == nil {
		panic("clientregistration.RequireInitialAccessToken requires a verify function")
	}
	return initialAccessTokenAdmission{verify: verify}
}

type initialAccessTokenAdmission struct {
	verify func(ctx context.Context, token string) (bool, error)
}

func (a initialAccessTokenAdmission) Admit(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	return a.verify(ctx, token)
}
