// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	validators_models "github.com/gonewx/wicket/validators/models"
	"github.com/stretchr/testify/require"
)

// issuerDelivered reports the iss value the written response carries to the
// client in the request's response mode, and whether it is present at all.
func issuerDelivered(t *testing.T, tc *authorizeResultTests, mode string) (string, bool) {
	t.Helper()
	if mode == wicket.ResponseModesFormPost {
		require.Equal(t, http.StatusOK, tc.writer.Code)
		page := tc.writer.Body.String()
		const prefix = "<input type='hidden' name='iss' value='"
		start := strings.Index(page, prefix)
		if start < 0 {
			return "", false
		}
		rest := page[start+len(prefix):]
		end := strings.Index(rest, "'")
		if end < 0 {
			t.Fatalf("iss input has no closing quote: %s", page)
		}
		return html.UnescapeString(rest[:end]), true
	}
	require.Equal(t, http.StatusFound, tc.writer.Code)
	u, err := url.Parse(tc.writer.Header().Get("Location"))
	require.NoError(t, err)
	values := u.Query()
	if mode == wicket.ResponseModesFragment {
		values, err = url.ParseQuery(u.Fragment)
		require.NoError(t, err)
	}
	_, ok := values["iss"]
	return values.Get("iss"), ok
}

func TestAuthorizeResponseHandlerErrorToClientCarriesIssuerPerSwitch(t *testing.T) {
	const issuer = "https://issuer.example"

	for _, mode := range []string{wicket.ResponseModesQuery, wicket.ResponseModesFragment, wicket.ResponseModesFormPost} {
		for _, emit := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/emit=%v", mode, emit), func(t *testing.T) {
				a := require.New(t)

				tc := newAuthorizeResultTests()
				tc.options.EmitIssuerIdentificationResponseParameter = emit
				tc.response.Error = wicket.AuthorizeErrorsAccessDenied
				tc.response.Issuer = issuer
				tc.response.Request = validators_models.NewValidatedAuthorizeRequest()
				tc.response.Request.ResponseMode = mode
				tc.response.Request.RedirectUri = "http://client/callback"
				tc.response.Request.State = "state"

				a.NoError(tc.subject.Execute(tc.writer, tc.httpRequest))
				a.Empty(tc.mockErrorMessageStore.Messages)

				iss, ok := issuerDelivered(t, tc, mode)
				if emit {
					a.True(ok, "iss missing from the error response")
					a.Equal(issuer, iss)
				} else {
					a.False(ok, "iss emitted while the switch is off")
				}
			})
		}
	}
}

func TestError_error_page_message_redirect_uri_carries_issuer_per_switch(t *testing.T) {
	const issuer = "https://issuer.example"

	for _, emit := range []bool{true, false} {
		t.Run(fmt.Sprintf("emit=%v", emit), func(t *testing.T) {
			a := require.New(t)

			tc := newAuthorizeResultTests()
			tc.options.EmitIssuerIdentificationResponseParameter = emit
			tc.response.Error = wicket.AuthorizeErrorsInvalidRequest
			tc.response.Issuer = issuer
			tc.response.Request = validators_models.NewValidatedAuthorizeRequest()
			tc.response.Request.ResponseMode = wicket.ResponseModesQuery
			tc.response.Request.RedirectUri = "http://client/callback"

			a.NoError(tc.subject.Execute(tc.writer, tc.httpRequest))

			// a non-safe error still goes to the error page, never the client
			a.True(strings.HasPrefix(tc.writer.Header().Get("Location"), "https://server/error"))
			a.Len(tc.mockErrorMessageStore.Messages, 1)

			redirectUri := tc.mockErrorMessageStore.Messages[0].Data.RedirectUri
			u, err := url.Parse(redirectUri)
			a.NoError(err)
			a.True(strings.HasPrefix(redirectUri, "http://client/callback"))
			_, ok := u.Query()["iss"]
			if emit {
				a.True(ok, "iss missing from error page redirect uri %q", redirectUri)
				a.Equal(issuer, u.Query().Get("iss"))
			} else {
				a.False(ok, "iss present in error page redirect uri %q", redirectUri)
			}
		})
	}
}
