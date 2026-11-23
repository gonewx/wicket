// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// The high security profile gathers the constraints of the FAPI 2.0
// Security Profile behind one switch. It does not rewrite the feature
// options the host declared on ServerConfig: those tightenings are folded
// into the effective value a getter returns ("declared or profile"), so the
// order in which the host calls the switches does not matter. Three
// WicketOptions fields are the exception: Freeze sets UseSeeOtherRedirects
// and EmitIssuerIdentificationResponseParameter to true on the bound
// options, overriding an explicit false of the host, and sets
// UserInteraction.ConsentAnswerLifetime to five minutes unless the host set
// a positive lifetime. Features that need host seams
// (pushed authorization, DPoP, private_key_jwt, mutual TLS) are not enabled
// by the profile; Freeze reports every missing one at once, together with
// every server signing credential whose algorithm the profile does not
// accept.

// highSecurityProfileSigningAlgorithms are the signature algorithms the
// profile accepts for client assertions, DPoP proofs, request objects and
// the server's own signing credentials. validators_impl holds the single
// source.
var highSecurityProfileSigningAlgorithms = validators_impl.HighSecurityProfileSigningAlgorithms()

// highSecurityProfileRequestUriLifetimeLimit is the pushed authorization
// request_uri lifetime the effective server lifetime must stay below.
const highSecurityProfileRequestUriLifetimeLimit = validators_impl.HighSecurityProfileRequestUriLifetimeLimit * time.Second

// highSecurityProfileConsentAnswerLifetime is the consent answer lifetime the
// profile sets when the host set none.
const highSecurityProfileConsentAnswerLifetime = 5 * time.Minute

// EnableHighSecurityProfile declares the high security profile enabled. It
// must be called before Freeze. A repeated call has no further effect.
//
// While it is enabled, pushed authorization is required of every client,
// request objects need an asymmetric signature, the client_credentials grant
// needs client authentication, browser redirects use 303, the authorization
// response carries iss, a consent answer expires five minutes after it was
// recorded unless the host set a positive UserInteraction.ConsentAnswerLifetime,
// private_key_jwt assertions and DPoP proofs are
// accepted only with PS256 or ES256 among the configured algorithms, request
// objects (authorization, pushed authorization and CIBA) only with PS256 or
// ES256, and discovery advertises only those two under the ID token, request
// object, CIBA request and introspection signing algorithm keys; it also
// enables data protection (see EnableDataProtection), with a random key and a
// warning when the host set none, and it revokes the online refresh tokens
// of a browser session at logout (see SetRevokeOnlineRefreshTokensOnLogout);
// a JWT bearer handler built by the container answers challenges with the
// RFC 6750 bearer challenge (jwt.Options.IncludeBearerChallenge), while a
// handler built by hand from its own options is not affected.
// Freeze fails unless pushed authorization, a sender constraint (DPoP or mutual
// TLS) and an asymmetric client authentication (private_key_jwt or mutual
// TLS) are enabled, and fails unless a replay registry source is available
// (an injected registry or AllowInMemoryReplayRegistryFallback), which the
// jti replay check of CIBA request objects needs; it also fails for a client
// of the static list that conflicts with the profile; a client of an injected
// store that conflicts is treated as an invalid client on read. Freeze also
// fails for every server signing credential outside PS256 and ES256: with
// automatic key management enabled, every algorithm of
// KeyManagement.AllowedAlgorithms outside them (the key manager cannot create
// PS256 keys, so set AllowedAlgorithms and DefaultAlgorithm to ES256);
// otherwise every credential of the injected signing credential stores, read
// once at Freeze, outside them, and every store that fails to answer. A
// credential the host store hands out after Freeze is not checked again.
func (c *ServerConfig) EnableHighSecurityProfile() {
	if c.frozen {
		panic("EnableHighSecurityProfile must not be called after Freeze")
	}
	c.highSecurityProfileEnabled = true
}

// HighSecurityProfileEnabled reports whether the high security profile was
// declared enabled.
func (c *ServerConfig) HighSecurityProfileEnabled() bool {
	return c != nil && c.highSecurityProfileEnabled
}

// highSecurityProfileAlgorithms returns those of the configured algorithms
// the profile accepts, in configuration order. The result stays empty when
// none is accepted; it is never replaced by a default.
func highSecurityProfileAlgorithms(configured []string) []string {
	accepted := make([]string, 0, len(configured))
	for _, algorithm := range configured {
		if slices.Contains(highSecurityProfileSigningAlgorithms, algorithm) && !slices.Contains(accepted, algorithm) {
			accepted = append(accepted, algorithm)
		}
	}
	return accepted
}

// bindHighSecurityProfileOptions records a materialized WicketOptions value
// so that Freeze can apply the profile to it. The options are materialized
// while the container is built, before the host can declare the profile.
// Freeze's user interaction URL check (di/user_interaction_urls.go) also reads
// every bound value, so the binding must stay unconditional.
func (c *ServerConfig) bindHighSecurityProfileOptions(options *config_options.WicketOptions) {
	if c == nil || options == nil {
		return
	}
	c.highSecurityProfileOptionsMu.Lock()
	defer c.highSecurityProfileOptionsMu.Unlock()
	if !slices.Contains(c.highSecurityProfileOptions, options) {
		c.highSecurityProfileOptions = append(c.highSecurityProfileOptions, options)
	}
	if c.HighSecurityProfileEnabled() {
		applyHighSecurityProfileOptions(options)
	}
}

// applyHighSecurityProfileOptions turns on the protocol options the profile
// requires: 303 redirects and the iss authorization response parameter. It
// also bounds the consent answer lifetime when the host left it unbounded.
func applyHighSecurityProfileOptions(options *config_options.WicketOptions) {
	options.UseSeeOtherRedirects = true
	options.EmitIssuerIdentificationResponseParameter = true
	if options.UserInteraction != nil && options.UserInteraction.ConsentAnswerLifetime <= 0 {
		options.UserInteraction.ConsentAnswerLifetime = highSecurityProfileConsentAnswerLifetime
	}
}

// applyHighSecurityProfileToOptions applies the enabled profile to every
// bound WicketOptions value.
func (c *ServerConfig) applyHighSecurityProfileToOptions() {
	if !c.HighSecurityProfileEnabled() {
		return
	}
	c.highSecurityProfileOptionsMu.Lock()
	defer c.highSecurityProfileOptionsMu.Unlock()
	for _, options := range c.highSecurityProfileOptions {
		applyHighSecurityProfileOptions(options)
	}
}

// highSecurityProfileDeficiencies lists every prerequisite the enabled
// profile misses and every conflict of a client of the static list,
// including token endpoint authentication signing algorithms outside the
// narrowed set or listed without private_key_jwt (the algorithm rule of the
// default client configuration validator).
func (c *ServerConfig) highSecurityProfileDeficiencies() []string {
	if !c.HighSecurityProfileEnabled() {
		return nil
	}
	var missing []string
	if !c.PushedAuthorizationRequestsEnabled() {
		missing = append(missing, "pushed authorization requests are not enabled")
	} else if lifetime := c.PushedAuthorizationRequestsOptions().RequestUriLifetime; lifetime >= highSecurityProfileRequestUriLifetimeLimit {
		missing = append(missing, fmt.Sprintf("the pushed authorization request_uri lifetime %s is not below %s", lifetime, highSecurityProfileRequestUriLifetimeLimit))
	}
	if !c.DPoPEnabled() && !c.ClientCertificateAuthenticationEnabled() {
		missing = append(missing, "no sender constraint is enabled: enable DPoP or mutual TLS client authentication")
	}
	if !c.PrivateKeyJwtEnabled() && !c.ClientCertificateAuthenticationEnabled() {
		missing = append(missing, "no asymmetric client authentication is enabled: enable private_key_jwt or mutual TLS client authentication")
	}
	if c.PrivateKeyJwtEnabled() && len(c.PrivateKeyJwtOptions().SigningAlgorithms) == 0 {
		missing = append(missing, "private_key_jwt accepts neither PS256 nor ES256")
	}
	if c.DPoPEnabled() && len(c.DPoPOptions().SigningAlgorithms) == 0 {
		missing = append(missing, "DPoP accepts neither PS256 nor ES256")
	}
	missing = append(missing, c.highSecurityProfileSigningCredentialDeficiencies()...)
	for _, client := range c.Clients() {
		if client == nil {
			continue
		}
		conflicts := validators_impl.HighSecurityProfileConflicts(client)
		if message := validators_impl.HighSecurityProfileSigningAlgorithmConflict(c, client); message != "" {
			conflicts = append(conflicts, message)
		}
		if len(conflicts) > 0 {
			missing = append(missing, fmt.Sprintf("client %q conflicts with the profile: %s", client.ClientId, strings.Join(conflicts, "; ")))
		}
	}
	return missing
}

// highSecurityProfileSigningCredentialDeficiencies lists the server signing
// material the profile does not accept, from the source the key material
// service signs with: the automatic key manager when a bound WicketOptions
// enables it, the injected signing credential stores otherwise. A store
// error is reported by store position only; neither the error text nor any
// key material reaches the message.
func (c *ServerConfig) highSecurityProfileSigningCredentialDeficiencies() []string {
	var missing []string
	if keyManagement := c.boundEnabledKeyManagement(); len(keyManagement) > 0 {
		for _, options := range keyManagement {
			for _, algorithm := range options.AllowedAlgorithms {
				if !slices.Contains(highSecurityProfileSigningAlgorithms, algorithm) {
					missing = append(missing, fmt.Sprintf("automatic key management allows the signing algorithm %s, which is neither PS256 nor ES256", algorithm))
				}
			}
		}
		return missing
	}
	for index, store := range c.SigningCredentialStores() {
		if store == nil {
			continue
		}
		credentials, err := store.GetSigningCredentials(context.Background())
		if err != nil {
			missing = append(missing, fmt.Sprintf("signing credential store %d could not be read to check its algorithm", index))
			continue
		}
		if credentials == nil {
			continue
		}
		if !slices.Contains(highSecurityProfileSigningAlgorithms, credentials.Algorithm) {
			missing = append(missing, fmt.Sprintf("the signing credential of store %d uses the algorithm %q, which is neither PS256 nor ES256", index, credentials.Algorithm))
		}
	}
	return missing
}

// boundEnabledKeyManagement returns the key management options of every
// bound WicketOptions value that enables automatic key management.
func (c *ServerConfig) boundEnabledKeyManagement() []*config_options.KeyManagementOptions {
	c.highSecurityProfileOptionsMu.Lock()
	defer c.highSecurityProfileOptionsMu.Unlock()
	var enabled []*config_options.KeyManagementOptions
	for _, options := range c.highSecurityProfileOptions {
		if options != nil && options.KeyManagement != nil && options.KeyManagement.Enabled && !slices.Contains(enabled, options.KeyManagement) {
			enabled = append(enabled, options.KeyManagement)
		}
	}
	return enabled
}

// requireHighSecurityProfile panics with every deficiency of the enabled
// profile at once, and applies the profile to the bound options otherwise.
func (c *ServerConfig) requireHighSecurityProfile() {
	if missing := c.highSecurityProfileDeficiencies(); len(missing) > 0 {
		panic("high security profile cannot be served: " + strings.Join(missing, "; "))
	}
	c.applyHighSecurityProfileToOptions()
}
