// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package jwt

import (
	"net/http"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/gonewx/wicket/auth/core"
)

type Options struct {
	*core.SchemeOptions

	// Deprecated: RequireHttpsMetadata has no effect, because the handler
	// retrieves no metadata. Setting it logs a warning.
	RequireHttpsMetadata bool

	// Deprecated: MetadataAddress has no effect, because the handler retrieves
	// no metadata. Set TokenValidationParameters.Keys and ValidIssuer instead.
	// Setting it logs a warning.
	MetadataAddress string

	// Deprecated: Authority has no effect: neither keys nor the valid issuer
	// are derived from it. Set TokenValidationParameters.Keys and ValidIssuer
	// instead; without ValidIssuer the issuer of a token is not checked.
	// Setting it logs a warning.
	Authority string

	// Gets or sets a single valid audience value for any received OpenIdConnect token.
	// This value is passed into TokenValidationParameters.ValidAudience if that property is empty.
	// While both are empty the audience of a token is not checked.
	Audience string

	// Gets or sets the challenge to put in the "WWW-Authenticate" header.
	// An empty (or white space only) value stands for "Bearer". It is read
	// only while IncludeBearerChallenge is set and Options.DPoP is nil.
	Challenge string

	// // The HttpMessageHandler used to retrieve metadata.
	// // This cannot be set at the same time as BackchannelCertificateValidator unless the value
	// // is a WebRequestHandler.
	// BackchannelHttpHandler HttpMessageHandler?
	//
	// Deprecated: BackchannelHttpHandler has no effect, because the handler
	// retrieves no metadata. Setting it logs a warning.
	BackchannelHttpHandler http.RoundTripper

	// // The Backchannel used to retrieve metadata.
	// Backchannel HttpClient

	// // Gets or sets the timeout when using the backchannel to make an http call.
	// BackchannelTimeout TimeSpan

	// Configuration provided directly by the developer. If provided, then MetadataAddress and the Backchannel properties
	// will not be used. This information should not be updated during request processing.
	// Configuration *openid.OpenIdConnectConfig

	// Responsible for retrieving, caching, and refreshing the configuration from metadata.
	// If not provided, then one will be created using the MetadataAddress and Backchannel properties.
	// ConfigurationManager IConfigurationManager<OpenIdConnectConfiguration>?

	// Deprecated: RefreshOnIssuerKeyNotFound has no effect, because the handler
	// retrieves no keys. The host replaces TokenValidationParameters.Keys when
	// the issuer rolls its keys over. Setting it logs a warning.
	RefreshOnIssuerKeyNotFound bool

	// Gets the ordered list of <see cref="ISecurityTokenValidator"/> used to validate access tokens.
	SecurityTokenValidators []SecurityTokenValidator

	// ValidateOptions are further checks a token has to pass, applied in
	// addition to TokenValidationParameters: a token has to satisfy both. A
	// clock, a skew or a truncation given here replaces the value of
	// TokenValidationParameters, and is itself replaced by one given in
	// TokenValidationParameters.ValidateOptions. WithResetValidators(true) is
	// ignored with a warning; set ValidateLifetime instead.
	ValidateOptions []jwt.ValidateOption

	// Gets or sets the parameters used to validate identity tokens.
	// <remarks>Contains the types and definitions required for validating a token.</remarks>
	// <exception cref="ArgumentNullException">if 'value' is null.</exception>
	TokenValidationParameters *TokenValidationParameters

	// Defines whether the  token should be stored in the
	// <see cref="AuthenticationProperties"/> after a successful authorization.
	SaveToken bool

	// Defines whether the token validation errors should be returned to the caller.
	// Enabled by default, this option can be disabled to prevent the JWT handler
	// from returning an error and an error_description in the WWW-Authenticate header.
	// It is read only while IncludeBearerChallenge is set and Options.DPoP is nil.
	IncludeErrorDetails bool

	// IncludeBearerChallenge, while DPoP is nil, makes a challenge send the
	// WWW-Authenticate header of RFC 6750 section 3: the Challenge value
	// ("Bearer" when empty), followed while IncludeErrorDetails is set and
	// the authentication failed by error="invalid_token" and a fixed
	// error_description for an expired, not yet valid, wrongly issued or
	// wrongly addressed token or one without exp (never the validator's own
	// error text). A request presenting no token gets the scheme alone.
	// While it and IncludeErrorDetails are set a challenge consults the
	// authentication of the request. The default is false, keeping the bare
	// 401. A handler built by the container turns it on while the high
	// security profile of the server configuration is enabled; a handler
	// built by hand from its own options is not affected by the profile.
	IncludeBearerChallenge bool

	// Gets or sets the <see cref="MapInboundClaims"/> property on the default instance of <see cref="JwtSecurityTokenHandler"/> in SecurityTokenValidators, which is used when determining
	// whether or not to map claim types that are extracted when validating a <see cref="JwtSecurityToken"/>.
	// <para>If this is set to true, the Claim Type is set to the JSON claim 'name' after translating using this mapping. Otherwise, no mapping occurs.</para>
	// <para>The default value is true.</para>
	// public bool MapInboundClaims
	// {
	//     get => _defaultHandler.MapInboundClaims;
	//     set => _defaultHandler.MapInboundClaims = value;
	// }

	// Deprecated: AutomaticRefreshInterval has no effect, because the handler
	// retrieves no metadata. Setting it logs a warning.
	AutomaticRefreshInterval time.Duration

	// Deprecated: RefreshInterval has no effect, because the handler retrieves
	// no metadata. Setting it logs a warning.
	RefreshInterval time.Duration

	// CertificateBindingSource, when set, makes the handler fail a token bound
	// to a client certificate (cnf / x5t#S256, RFC 8705 §3) unless the request
	// presents that certificate as read from this source. Nil disables the check.
	// While it is set, a token produced by a custom SecurityTokenValidator (any
	// SecurityToken other than the built-in handler's) fails authentication.
	CertificateBindingSource CertificateSource

	// DPoP, when set, makes the handler accept access tokens presented with
	// the DPoP authorization scheme (RFC 9449 section 7) and refuse DPoP
	// bound tokens presented as bearer tokens. It has to be made by
	// NewDPoPValidation; nil disables DPoP validation. While it is set, a
	// token produced by a custom SecurityTokenValidator (any SecurityToken
	// other than the built-in handler's) fails authentication.
	//
	// A token supplied by the MessageReceived event excludes the DPoP
	// scheme: it counts as a bearer token, the Authorization header is not
	// read, so no DPoP proof is checked and a DPoP bound token supplied
	// that way is refused. Hosts using DPoP should not supply tokens from
	// MessageReceived.
	DPoP *DPoPValidation

	// RejectDPoPBoundBearerTokens, while DPoP is nil, makes the handler fail
	// with ErrDPoPTokenBinding a token bound to a DPoP proof key (cnf.jkt,
	// RFC 9449 section 6) presented as a bearer token, a token whose cnf is
	// malformed or cannot be read, and any token produced by a custom
	// SecurityTokenValidator (any SecurityToken other than the built-in
	// handler's). Such a failure is answered 401 Bearer realm="wicket",
	// error="invalid_token" with Cache-Control: no-store, no-cache,
	// max-age=0 and Pragma: no-cache, as the userinfo endpoint does; other
	// failures keep the default challenge (the bare 401, or the bearer
	// challenge while IncludeBearerChallenge is set). While it is set, a challenge consults the
	// authentication of the request, so a host that challenges without
	// authenticating first raises MessageReceived and runs the validators. Unbound tokens and
	// tokens bound to a client certificate only are unaffected. While DPoP is
	// set this option has no effect, DPoP validation already refusing bound
	// bearer tokens. The default is false.
	RejectDPoPBoundBearerTokens bool
}

func NewOptions() *Options {
	return &Options{
		SchemeOptions: core.NewSchemeOptions(),
		SecurityTokenValidators: []SecurityTokenValidator{
			NewSecurityTokenHandler(),
		},
		TokenValidationParameters: NewTokenValidationParameters(),
		IncludeErrorDetails:       true,
	}
}

func (o *Options) New() *Options {
	return NewOptions()
}

// The object provided by the application to process events raised by the  authentication handler.
// The application may implement the interface fully, or it may create an instance of JwtEvents
// and assign delegates only to the events it wants to process.
func (o *Options) Events() any {
	return o.SchemeOptions.Events()
}

func (o *Options) SetEvents(v any) {
	o.SchemeOptions.SetEvents(v)
}
