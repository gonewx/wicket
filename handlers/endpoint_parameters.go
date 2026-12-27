// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/gonewx/wicket"
)

// clientAuthenticationParameters are the parameters a client or an API
// resource authenticates itself with.
var clientAuthenticationParameters = []string{
	"client_id",
	"client_secret",
	"client_assertion",
	"client_assertion_type",
}

// The parameters each endpoint knows. resource is in none of the lists: it
// may be repeated (RFC 8707 section 2).
var (
	introspectionParameters = slices.Concat(clientAuthenticationParameters, []string{
		"token",
		"token_type_hint",
	})
	backchannelAuthenticationParameters = slices.Concat(clientAuthenticationParameters, []string{
		wicket.BackchannelAuthenticationRequestScope,
		wicket.BackchannelAuthenticationRequestRequest,
		wicket.BackchannelAuthenticationRequestAcrValues,
		wicket.BackchannelAuthenticationRequestBindingMessage,
		wicket.BackchannelAuthenticationRequestClientNotificationToken,
		wicket.BackchannelAuthenticationRequestIdTokenHint,
		wicket.BackchannelAuthenticationRequestLoginHint,
		wicket.BackchannelAuthenticationRequestLoginHintToken,
		wicket.BackchannelAuthenticationRequestRequestedExpiry,
		wicket.BackchannelAuthenticationRequestUserCode,
	})
	deviceAuthorizationParameters = slices.Concat(clientAuthenticationParameters, []string{
		wicket.AuthorizeRequestScope,
	})
)

// repeatedBackchannelParameter returns the description of the error for a
// parameter that a backchannel authentication request repeats, or "". The
// parameters next to a request object are left to the validator, which knows
// whether the object replaces them.
func repeatedBackchannelParameter(values url.Values) string {
	if values.Get(wicket.BackchannelAuthenticationRequestRequest) == "" {
		return repeatedParameter(values, backchannelAuthenticationParameters)
	}
	return repeatedParameter(values, append([]string{wicket.BackchannelAuthenticationRequestRequest}, clientAuthenticationParameters...))
}

// parameterInUrl returns the description of the error for the first of names,
// or of others, in the query of the request, or "". These parameters belong in
// the request body: URLs end up in access logs (RFC 6749 section 2.3.1,
// RFC 7662 section 4). The parameters the server does not know are left to
// the validators of the host.
func parameterInUrl(r *http.Request, names []string, others ...string) string {
	query := r.URL.Query()
	for _, name := range slices.Concat(names, others) {
		if query.Has(name) {
			return name + " must be sent in the request body"
		}
	}
	return ""
}
