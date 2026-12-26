// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package options

import (
	"time"

	optspkg "github.com/gonewx/wicket/di/options"
)

var _ optspkg.Entity[*WicketOptions] = (*WicketOptions)(nil)

type WicketOptions struct {
	IssuerUri string
	// LowerCaseIssuerUri has no effect: the issuer is used as it is written.
	//
	// Deprecated: Write IssuerUri the way clients shall see it.
	LowerCaseIssuerUri bool
	AccessTokenJwtType string
	// EmitStaticAudienceClaim gives an access token that is for no API resource
	// the issuer as its audience (RFC 9068, sections 2.2 and 3). Such a token
	// carries no aud claim otherwise. Defaults to false.
	EmitStaticAudienceClaim                   bool
	EmitScopesAsSpaceDelimitedStringInJwt     bool
	EmitIssuerIdentificationResponseParameter bool
	EmitStateHash                             bool
	StrictJarValidation                       bool
	// JwtRequestClockSkew is the clock skew tolerated when the exp, nbf and
	// iat claims of a request object (JAR, at the authorize endpoint and the
	// backchannel authentication endpoint) are checked. Defaults to 0; a value
	// of 0 or less tolerates no skew.
	JwtRequestClockSkew time.Duration
	// UseSeeOtherRedirects makes the browser redirects produced by the authorize
	// endpoint (and its callback) and the end session endpoint answer 303 See
	// Other instead of 302 Found, whatever the request method. A 302 lets a
	// user agent replay a POST body (which may carry credentials or authorization
	// parameters) to the redirect target; RFC 9700 §4.12 and FAPI 2.0 Security
	// Profile §5.3.2.2 recommend 303. Defaults to false, which keeps 302.
	UseSeeOtherRedirects bool
	// ValidateTenantOnAuthorization has no effect: no tenant is checked.
	//
	// Deprecated: Check the tenant in a validator set with
	// di.ServerConfig.SetCustomAuthorizeRequestValidator.
	ValidateTenantOnAuthorization bool
	Endpoints                     *EndpointsOptions
	Discovery                     *DiscoveryOptions
	Authentication                *AuthenticationOptions
	// Events                                    EventsOptions
	InputLengthRestrictions *InputLengthRestrictions
	UserInteraction         *UserInteractionOptions
	// Caching            CachingOptions
	Cors                      *CorsOptions
	Csp                       *CspOptions
	Validation                *ValidationOptions
	DeviceFlow                DeviceFlowOptions
	BackchannelAuthentication *BackchannelAuthenticationOptions
	// Logging            LoggingOptions
	MutualTls        *MutualTlsOptions
	KeyManagement    *KeyManagementOptions
	PersistentGrants *PersistentGrantOptions
	// LicenseKey         string
	DynamicProviders   *DynamicProviderOptions
	ServerSideSessions *ServerSideSessionOptions
	TrustedProxy       *TrustedProxyOptions
}

func NewWicketOptions() *WicketOptions {
	return &WicketOptions{
		LowerCaseIssuerUri:                        true,
		AccessTokenJwtType:                        "at+jwt",
		EmitIssuerIdentificationResponseParameter: true,
		Endpoints:      NewEndpointsOptions(),
		Discovery:      NewDiscoveryOptions(),
		Authentication: NewAuthenticationOptions(),
		// Events: NewEventsOptions(),
		InputLengthRestrictions: NewInputLengthRestrictions(),
		UserInteraction:         NewUserInteractionOptions(),
		// Caching: NewCachingOptions(),
		Cors:                      NewCorsOptions(),
		Csp:                       NewCspOptions(),
		Validation:                NewValidationOptions(),
		DeviceFlow:                *NewDeviceFlowOptions(),
		BackchannelAuthentication: NewBackchannelAuthenticationOptions(),
		// Logging: NewLoggingOptions(),
		MutualTls:          NewMutualTlsOptions(),
		KeyManagement:      NewKeyManagementOptions(),
		PersistentGrants:   NewPersistentGrantOptions(),
		DynamicProviders:   NewDynamicProviderOptions(),
		ServerSideSessions: NewServerSideSessionOptions(),
		TrustedProxy:       NewTrustedProxyOptions(),
	}
}

// Entity[T] simulates dotnet's new() generic constraint on the Go side.
// OptionsFactory.Create instantiates options through zero.New().
func (o *WicketOptions) New() *WicketOptions {
	return NewWicketOptions()
}
