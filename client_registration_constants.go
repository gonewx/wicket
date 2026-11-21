// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wicket

// Routes of the client registration endpoint (RFC 7591).
var (
	// ProtocolRoutePathsClientRegistration is the route of the client
	// registration endpoint. The client configuration endpoint of a
	// registered client is the same route with the client_id query
	// parameter.
	ProtocolRoutePathsClientRegistration = ProtocolRoutePathsConnectPathPrefix + "/register"
)

// Dynamic client registration (RFC 7591).
const (
	// EndpointNamesClientRegistration names the client registration
	// endpoint.
	EndpointNamesClientRegistration = "ClientRegistration"

	// EndpointAuthenticationMethodsNone is the token endpoint
	// authentication method of a public client, which does not
	// authenticate (RFC 7591 section 2).
	EndpointAuthenticationMethodsNone = "none"

	// ClientRegistrationErrorsInvalidRedirectUri says that a redirection
	// URI of the registration request is invalid (RFC 7591 section 3.2.2).
	ClientRegistrationErrorsInvalidRedirectUri = "invalid_redirect_uri"
	// ClientRegistrationErrorsInvalidClientMetadata says that a client
	// metadata value of the registration request is invalid (RFC 7591
	// section 3.2.2).
	ClientRegistrationErrorsInvalidClientMetadata = "invalid_client_metadata"
	// ClientRegistrationErrorsUnapprovedSoftwareStatement says that the
	// software statement of the registration request is not approved by
	// this server (RFC 7591 section 3.2.2).
	ClientRegistrationErrorsUnapprovedSoftwareStatement = "unapproved_software_statement"
)
