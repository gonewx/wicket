// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// RequireAsymmetricRequestObjects declares that request objects (the
// request and request_uri authorize parameters, and the request parameter of
// the CIBA backchannel authentication endpoint) are accepted only when
// signed with an asymmetric algorithm (RS, PS or ES with SHA-256, -384 or
// -512); symmetric signatures and keys are refused, and discovery advertises
// only those algorithms. A CIBA request object must also carry aud, iss,
// exp, iat, nbf and jti, and its parameters replace the form parameters
// (CIBA Core section 7.1.1), and it is accepted only from a client that
// registered its header algorithm as
// BackchannelAuthenticationRequestSigningAlgorithm (CIBA Core section 4).
// It must be called before Freeze. A repeated
// call has no further effect.
func (c *ServerConfig) RequireAsymmetricRequestObjects() {
	c.mustBeMutable("RequireAsymmetricRequestObjects")
	c.asymmetricRequestObjectsRequired = true
}

// AsymmetricRequestObjectsRequired reports whether request objects require
// an asymmetric signature: declared so, or the high security profile is
// enabled. It covers the authorize request objects and the CIBA request
// parameter alike.
func (c *ServerConfig) AsymmetricRequestObjectsRequired() bool {
	return c != nil && (c.asymmetricRequestObjectsRequired || c.HighSecurityProfileEnabled())
}

// RequireClientCredentialsAuthentication declares that the
// client_credentials grant is issued only to a client that actually
// authenticated at the token endpoint: with a required secret, a
// private_key_jwt assertion or a TLS client certificate. A client without a
// required secret is refused with invalid_client. It must be called before
// Freeze. A repeated call has no further effect.
func (c *ServerConfig) RequireClientCredentialsAuthentication() {
	c.mustBeMutable("RequireClientCredentialsAuthentication")
	c.clientCredentialsAuthenticationRequired = true
}

// ClientCredentialsAuthenticationRequired reports whether the
// client_credentials grant requires client authentication: declared so, or
// the high security profile is enabled.
func (c *ServerConfig) ClientCredentialsAuthenticationRequired() bool {
	return c != nil && (c.clientCredentialsAuthenticationRequired || c.HighSecurityProfileEnabled())
}

// PrivateKeyJwtSigningAlgorithms returns a copy of the algorithms the server
// accepts for private_key_jwt client assertions, or nil while the feature is
// not enabled. Client configuration validation reads it.
func (c *ServerConfig) PrivateKeyJwtSigningAlgorithms() []string {
	if c == nil || !c.PrivateKeyJwtEnabled() {
		return nil
	}
	return slices.Clone(c.PrivateKeyJwtOptions().SigningAlgorithms)
}

// BackchannelAuthenticationRequestSigningAlgorithms returns a copy of the
// algorithms the server accepts for signed CIBA authentication requests, or
// nil while request objects do not require an asymmetric signature: PS256
// and ES256 under the high security profile, the nine asymmetric algorithms
// otherwise. Discovery advertises the same set under
// backchannel_authentication_request_signing_alg_values_supported, and
// client configuration validation reads it.
func (c *ServerConfig) BackchannelAuthenticationRequestSigningAlgorithms() []string {
	if !c.AsymmetricRequestObjectsRequired() {
		return nil
	}
	if c.HighSecurityProfileEnabled() {
		return validators_impl.HighSecurityProfileSigningAlgorithms()
	}
	return validators_impl.AsymmetricRequestObjectSigningAlgorithms()
}

// withClientCredentialsAuthentication wraps the token endpoint's client
// authenticator so a client_credentials request of a client that did not
// authenticate is refused. It returns inner while the option is not
// declared.
func withClientCredentialsAuthentication(p godi.Provider, inner validators.ClientSecretValidator) validators.ClientSecretValidator {
	if !godi.GetRequired[*ServerConfig](p).ClientCredentialsAuthenticationRequired() {
		return inner
	}
	return validators_impl.NewClientCredentialsAuthenticationValidator(inner, godi.GetRequired[*slog.Logger](p))
}

// jwtRequestValidatorFromProvider yields the request object validator, which
// uses the registered keys of the client; the JwksUri is fetched only while
// private_key_jwt is enabled, as for client assertions. The validator is
// wrapped by the asymmetric request object decorator while that option is
// declared. While the high security profile is enabled the decorator accepts
// only PS256 and ES256.
func jwtRequestValidatorFromProvider(p godi.Provider) validators.JwtRequestValidator {
	cfg, ok := godi.Get[*ServerConfig](p)
	inner := validators_impl.NewRegisteredKeysRequestObjectValidator(
		validators_impl.NewJwtRequestValidator(
			godi.GetRequired[*config_options.WicketOptions](p),
			godi.GetRequired[services.IssuerNameService](p),
			godi.GetRequired[*slog.Logger](p),
		),
		godi.GetRequired[*clientassertion.KeySource](p),
		godi.GetRequired[services.SystemClock](p),
		ok && cfg.PrivateKeyJwtEnabled(),
	)
	if !ok || !cfg.AsymmetricRequestObjectsRequired() {
		return inner
	}
	if cfg.HighSecurityProfileEnabled() {
		return validators_impl.NewHighSecurityProfileRequestObjectValidator(inner)
	}
	return validators_impl.NewAsymmetricRequestObjectValidator(inner)
}

// withBackchannelAuthenticationRequestObjects wraps the CIBA request
// validator so that a request object is verified with the asymmetric request
// object validator and becomes the only source of the request parameters. It
// returns inner while request objects do not require an asymmetric
// signature. The decorator rejects a replayed jti while Freeze recorded the
// CIBA request object replay check (see enableCIBARequestObjectReplay).
func withBackchannelAuthenticationRequestObjects(p godi.Provider, inner validators.BackchannelAuthenticationRequestValidator) validators.BackchannelAuthenticationRequestValidator {
	cfg, ok := godi.Get[*ServerConfig](p)
	if !ok || !cfg.AsymmetricRequestObjectsRequired() {
		return inner
	}
	decorator := validators_impl.NewBackchannelAuthenticationRequestObjectValidator(
		inner,
		jwtRequestValidatorFromProvider(p),
		godi.GetRequired[*config_options.WicketOptions](p),
	)
	if cfg.replayDependentFeatureEnabled(cibaRequestObjectFeatureName) {
		decorator.SetReplayRegistry(
			godi.GetRequired[replay.Registry](p),
			godi.GetRequired[services.SystemClock](p),
			godi.GetRequired[*slog.Logger](p),
		)
	}
	return decorator
}
