// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/storeerr"
)

var signInNow = time.Unix(1_800_000_000, 0)

type signInClock struct{}

func (signInClock) Now() time.Time { return signInNow }

// ticketService records what it signs in and answers with a set result.
type ticketService struct {
	auth.Service
	signedIn []*claims.ClaimsPrincipal
	schemes  []string
	result   *auth.Result
	err      error
}

func (s *ticketService) Authenticate(_ *http.Request, _ http.ResponseWriter, scheme string) (*auth.Result, error) {
	s.schemes = append(s.schemes, scheme)
	return s.result, s.err
}

func (s *ticketService) SignIn(_ *http.Request, _ http.ResponseWriter, _ string, principal *claims.ClaimsPrincipal, _ *auth.Properties) error {
	s.signedIn = append(s.signedIn, principal)
	return nil
}

type signInSchemes struct {
	auth.SchemeProvider
	external []*auth.Scheme
	err      error
}

func (signInSchemes) GetDefaultSignInScheme() *auth.Scheme { return &auth.Scheme{Name: "cookies"} }
func (s signInSchemes) GetRequestHandlerSchemes() ([]*auth.Scheme, error) {
	return s.external, s.err
}

func claimOf(kind string, value any) *claims.Claim { return &claims.Claim{Type: kind, Value: value} }

func subjectClaim(value any) *claims.Claim { return claimOf(wicket.JwtClaimTypesSubject, value) }
func timeClaim(value any) *claims.Claim {
	return claimOf(wicket.JwtClaimTypesAuthenticationTime, value)
}

func principalWith(authenticationType string, list ...*claims.Claim) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(
		claims.NewClaimsIdentity(claims.WithAuthenticationType(authenticationType), claims.WithNameClaimType("nick"), claims.WithClaims(list))))
}

func sealed(t *testing.T, principal *claims.ClaimsPrincipal) string {
	t.Helper()
	raw, err := json.Marshal(principal)
	require.NoError(t, err)
	return string(raw)
}

func signInWith(inner *ticketService, schemes auth.SchemeProvider, logs *bytes.Buffer, scheme string, principal *claims.ClaimsPrincipal) error {
	service := NewWicketAuthenticationService(&wicket.Decorator[auth.Service]{Instance: inner}, schemes, signInClock{}, nil,
		slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), nil)
	return service.SignIn(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), scheme, principal, nil)
}

func TestSignInWithoutSubject(t *testing.T) {
	for name, principal := range map[string]*claims.ClaimsPrincipal{
		"nobody":       nil,
		"no identity":  claims.NewClaimsPrincipal(),
		"nil identity": {Identities: []*claims.ClaimsIdentity{nil}},
		"no sub":       principalWith("pwd", timeClaim(int64(1))),
		"empty":        principalWith("pwd", subjectClaim("")),
		"number":       principalWith("pwd", subjectClaim(7)),
		"second identity": {Identities: []*claims.ClaimsIdentity{
			principalWith("pwd").Identities[0], principalWith("pwd", subjectClaim("alice")).Identities[0]}},
	} {
		for _, scheme := range []string{"", "cookies"} {
			inner := &ticketService{}
			err := signInWith(inner, signInSchemes{}, &bytes.Buffer{}, scheme, principal)
			require.ErrorIs(t, err, ErrSignInWithoutSubject, name)
			require.Empty(t, inner.signedIn, name)
		}
		inner := &ticketService{}
		require.NoError(t, signInWith(inner, signInSchemes{}, &bytes.Buffer{}, "external", principal), name)
		require.Equal(t, []*claims.ClaimsPrincipal{principal}, inner.signedIn, name)
		require.Empty(t, inner.schemes, name)
	}
}

func TestSignInAuthenticationTime(t *testing.T) {
	seconds := signInNow.Unix() - 5
	for name, value := range map[string]any{
		"int": int(seconds), "int64": seconds, "uint32": uint32(seconds), "float64": float64(seconds),
		"json number": json.Number("1799999995"), "digits": "1799999995",
	} {
		inner := &ticketService{}
		principal := principalWith("pwd", subjectClaim("alice"), timeClaim(value), timeClaim(int64(3)), claimOf("role", "admin"))
		before := sealed(t, principal)
		require.NoError(t, signInWith(inner, signInSchemes{}, &bytes.Buffer{}, "", principal), name)
		written := inner.signedIn[0]
		require.Equal(t, []*claims.Claim{timeClaim(seconds)}, written.FindAll(wicket.JwtClaimTypesAuthenticationTime), name)
		require.Equal(t, "admin", written.FindFirst("role").Value, name)
		require.Equal(t, "nick", written.Identities[0].NameClaimType, name)
		require.Equal(t, "pwd", written.Identities[0].AuthenticationType(), name)
		require.Equal(t, before, sealed(t, principal), "the principal of the host is left alone")
		require.Empty(t, inner.schemes, "the session is only read when the time is missing")
	}
	for name, value := range map[string]any{
		"nil": nil, "zero": 0, "negative": -1, "date": "2026-12-01", "time": signInNow,
		"milliseconds": signInNow.UnixMilli(), "more than a day ahead": signInNow.Unix() + 86401,
	} {
		inner := &ticketService{}
		err := signInWith(inner, signInSchemes{}, &bytes.Buffer{}, "", principalWith("pwd", subjectClaim("alice"), timeClaim(value)))
		require.ErrorIs(t, err, ErrSignInAuthenticationTime, name)
		require.Empty(t, inner.signedIn, name)
	}
	inner := &ticketService{}
	complete := principalWith("pwd", subjectClaim("alice"), timeClaim(signInNow.Unix()+86400), claimOf(wicket.JwtClaimTypesIdentityProvider, "local"))
	require.NoError(t, signInWith(inner, signInSchemes{}, &bytes.Buffer{}, "", complete))
	require.Same(t, complete, inner.signedIn[0])
}

func TestSignInWithoutAuthenticationTime(t *testing.T) {
	session := func(list ...*claims.Claim) *auth.Result {
		return &auth.Result{Principal: principalWith("pwd", list...)}
	}
	for name, tc := range map[string]struct {
		result *auth.Result
		err    error
		want   any
	}{
		"no result":                   {want: signInNow.Unix()},
		"none":                        {result: auth.NoResult(), want: signInNow.Unix()},
		"failure":                     {result: &auth.Result{Failure: errors.New("expired")}, want: signInNow.Unix()},
		"failure with the user":       {result: &auth.Result{Failure: errors.New("expired"), Principal: principalWith("pwd", subjectClaim("alice"), timeClaim(int64(1_700_000_000)))}, want: signInNow.Unix()},
		"failure with another user":   {result: &auth.Result{Failure: errors.New("expired"), Principal: principalWith("pwd", subjectClaim("bob"))}, want: signInNow.Unix()},
		"no principal":                {result: &auth.Result{}, want: signInNow.Unix()},
		"error":                       {err: errors.New("store unavailable")},
		"error with a result":         {result: auth.NoResult(), err: errors.New("store unavailable")},
		"same user":                   {result: session(subjectClaim("alice"), timeClaim(float64(1_700_000_000))), want: int64(1_700_000_000)},
		"same user, unknown time":     {result: session(subjectClaim("alice"))},
		"same user, unusable time":    {result: session(subjectClaim("alice"), timeClaim(signInNow.UnixMilli()))},
		"another user":                {result: session(subjectClaim("bob"), timeClaim(int64(1_700_000_000)))},
		"user without sub":            {result: session(timeClaim(int64(1_700_000_000)))},
		"user with a sub of a number": {result: session(subjectClaim(7), timeClaim(int64(1_700_000_000)))},
	} {
		inner, logs := &ticketService{result: tc.result, err: tc.err}, &bytes.Buffer{}
		principal := principalWith("pwd", subjectClaim("alice"))
		before := sealed(t, principal)
		require.NoError(t, signInWith(inner, signInSchemes{}, logs, "", principal), name)
		require.Equal(t, []string{"cookies"}, inner.schemes, name)
		written := inner.signedIn[0].FindFirst(wicket.JwtClaimTypesAuthenticationTime)
		if tc.want == nil {
			require.Nil(t, written, name)
		} else {
			require.NotNil(t, written, name)
			require.Equal(t, tc.want, written.Value, name)
		}
		require.Equal(t, before, sealed(t, principal), name)
		require.Equal(t, 1, strings.Count(logs.String(), "the host gave no auth_time"), "%s: %s", name, logs)
		require.NotContains(t, logs.String(), "alice", name)
	}
}

func TestSignInWithoutIdentityProvider(t *testing.T) {
	external := signInSchemes{external: []*auth.Scheme{nil, {Name: "corporate"}}}
	for name, tc := range map[string]struct {
		schemes            signInSchemes
		authenticationType string
		given              any
		want               any
		warned             bool
	}{
		"external scheme":     {schemes: external, authenticationType: "corporate", want: "corporate"},
		"blank value":         {schemes: external, authenticationType: "corporate", given: "", want: "corporate"},
		"other type":          {schemes: external, authenticationType: "wicket"},
		"value of the host":   {schemes: external, authenticationType: "corporate", given: "local", want: "local"},
		"schemes unavailable": {schemes: signInSchemes{external: external.external, err: errors.New("unavailable")}, authenticationType: "corporate", warned: true},
	} {
		inner, logs := &ticketService{}, &bytes.Buffer{}
		list := []*claims.Claim{subjectClaim("alice"), timeClaim(signInNow.Unix())}
		if tc.given != nil {
			list = append(list, claimOf(wicket.JwtClaimTypesIdentityProvider, tc.given))
		}
		require.NoError(t, signInWith(inner, tc.schemes, logs, "cookies", principalWith(tc.authenticationType, list...)), name)
		found := inner.signedIn[0].FindAll(wicket.JwtClaimTypesIdentityProvider)
		if tc.want == nil {
			require.Empty(t, found, name)
		} else {
			require.Len(t, found, 1, name)
			require.Equal(t, tc.want, found[0].Value, name)
		}
		require.Equal(t, tc.warned, strings.Contains(logs.String(), "level=WARN"), name)
	}
}

// TestSignInDoesNotLogTheTextOfASchemeError: schemes can come from a store of
// the host, whose errors may repeat what it holds.
func TestSignInDoesNotLogTheTextOfASchemeError(t *testing.T) {
	const secret = "client-secret-of-a-provider"
	for name, tc := range map[string]struct {
		err  error
		kind string
	}{
		"plain":           {err: &os.PathError{Op: "read", Path: secret, Err: errors.New(secret)}, kind: "*fs.PathError"},
		"redacted before": {err: storeerr.Wrap("list schemes", &os.PathError{Op: "read", Path: secret, Err: errors.New(secret)}), kind: "*fs.PathError"},
		"wrapped":         {err: fmt.Errorf("list %s: %w", secret, errors.New(secret)), kind: "*fmt.wrapError"},
	} {
		inner, logs := &ticketService{}, &bytes.Buffer{}
		principal := principalWith("corporate", subjectClaim("alice"), timeClaim(signInNow.Unix()))
		require.NoError(t, signInWith(inner, signInSchemes{err: tc.err}, logs, "cookies", principal), name)
		require.NotContains(t, logs.String(), secret, name)
		require.NotContains(t, logs.String(), "alice", name)
		require.Contains(t, logs.String(), "errorType="+tc.kind, name)
	}
}
