// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/stretchr/testify/require"
)

// authOptionsScope is a godi.Provider test double exposing only
// optspkg.Options[*auth.Options] as the request scope.
type authOptionsScope struct {
	opts optspkg.Options[*auth.Options]
}

func (s authOptionsScope) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[optspkg.Options[*auth.Options]]() {
		return s.opts
	}
	return nil
}
func (s authOptionsScope) IsService(t reflect.Type) bool         { return s.GetService(t) != nil }
func (s authOptionsScope) IsKeyedService(reflect.Type, any) bool { return false }
func (s authOptionsScope) GetKeyedService(reflect.Type, any) any { return nil }
func (s authOptionsScope) GetKeyedServices(reflect.Type, any) []any {
	return nil
}
func (s authOptionsScope) CreateScope() godi.Scope { return s }
func (s authOptionsScope) Close() error            { return nil }

type fixedAuthOptions struct{ value *auth.Options }

func (f fixedAuthOptions) Value() (*auth.Options, error) { return f.value, nil }

// TestDefaultRedirectToAuthorizationEndpointStatus covers the default
// challenge event: on a request carrying a scope, the redirect status follows
// auth.Options.UseSeeOtherRedirects and the Location is unchanged.
func TestDefaultRedirectToAuthorizationEndpointStatus(t *testing.T) {
	t.Parallel()

	const target = "https://idp.example.com/authorize?client_id=c"
	cases := map[string]struct {
		seeOther bool
		want     int
	}{
		"switch off": {seeOther: false, want: http.StatusFound},
		"switch on":  {seeOther: true, want: http.StatusSeeOther},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			opts := auth.NewOptions()
			opts.UseSeeOtherRedirects = tc.seeOther
			request := httptest.NewRequest(http.MethodGet, "/login", nil)
			request = request.WithContext(hosting.ContextWithScope(request.Context(), authOptionsScope{opts: fixedAuthOptions{value: opts}}))
			response := httptest.NewRecorder()

			events := oauthcore.NewEvents[*oauthcore.Options]()
			ctx := authevents.NewRedirectContext(request, response, auth.NewScheme("oauth", "handler"),
				oauthcore.NewOptions(), auth.NewProperties(), target)
			require.NoError(t, events.RedirectToAuthorizationEndpoint(ctx))

			require.Equal(t, tc.want, response.Code)
			require.Equal(t, target, response.Header().Get("Location"))
		})
	}
}
