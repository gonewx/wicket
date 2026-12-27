// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/test/common"
	"github.com/stretchr/testify/require"
)

// signedInAs is an auth.Service that answers for the sign-in scheme.
type signedInAs struct {
	noopSignInService
	result *auth.Result
	err    error
}

func (s signedInAs) Authenticate(_ *http.Request, _ http.ResponseWriter, scheme string) (*auth.Result, error) {
	if scheme != "cookies" {
		return nil, errors.New("asked about the scheme " + scheme)
	}
	return s.result, s.err
}

// Remote schemes may share a sign-in scheme, so an identity counts for a remote
// scheme only if that scheme issued it.
func TestRemoteHandlerAuthenticatesOnlyItsOwnIdentity(t *testing.T) {
	t.Parallel()

	principal := claims.NewClaimsPrincipal()
	issuedBy := func(principal *claims.ClaimsPrincipal, items map[string]string) *auth.Result {
		return auth.Success(auth.NewTicket(principal, "cookies", &auth.Properties{Items: items}))
	}
	failed := auth.Fail(errors.New("the cookie cannot be read"))
	errService := errors.New("no session store")

	for name, tc := range map[string]struct {
		answer signedInAs
		// succeeds is whether the identity is returned; otherwise the result is a
		// failure, wantResult itself if that is set.
		succeeds   bool
		wantResult *auth.Result
		wantErr    error
	}{
		"issued by this scheme":    {answer: signedInAs{result: issuedBy(principal, map[string]string{AuthSchemeKey: "ext"})}, succeeds: true},
		"issued by another scheme": {answer: signedInAs{result: issuedBy(principal, map[string]string{AuthSchemeKey: "other"})}},
		"issuer not recorded":      {answer: signedInAs{result: issuedBy(principal, map[string]string{})}},
		"no principal":             {answer: signedInAs{result: issuedBy(nil, map[string]string{AuthSchemeKey: "ext"})}},
		"no result":                {},
		"sign-in scheme fails":     {answer: signedInAs{result: failed}, wantResult: failed},
		"sign-in scheme errs":      {answer: signedInAs{err: errService}, wantErr: errService},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := newKeyedProvider()
			provider.services[reflect.TypeFor[auth.Service]()] = auth.Service(tc.answer)
			request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			options := NewRemoteOptions()
			options.SetSignInScheme("cookies")
			h := &RemoteHandler[*RemoteOptions]{Handler: &Handler[*RemoteOptions]{
				Options:  options,
				Scheme:   auth.NewScheme("ext", "handler"),
				Logger:   common.NewTestLogger(),
				request:  request.WithContext(hosting.ContextWithScope(request.Context(), provider)),
				response: httptest.NewRecorder(),
			}}

			result, err := h.HandleAuthenticate()
			if tc.wantErr != nil {
				require.Same(t, tc.wantErr, err)
				require.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, result)
			if tc.succeeds {
				require.NoError(t, result.Failure)
				require.Equal(t, "ext", result.Ticket.Scheme)
				require.Same(t, principal, result.Ticket.Principal)
				return
			}
			require.Error(t, result.Failure)
			require.Nil(t, result.Ticket)
			if tc.wantResult != nil {
				require.Same(t, tc.wantResult, result)
			}
		})
	}
}
