// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"slices"

	"github.com/gonewx/wicket"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// highSecurityProfileAuthenticationMethods are the token endpoint
// authentication methods the high security profile accepts.
var highSecurityProfileAuthenticationMethods = []string{
	wicket.EndpointAuthenticationMethodsPrivateKeyJwt,
	wicket.EndpointAuthenticationMethodsTlsClientAuth,
	wicket.EndpointAuthenticationMethodsSelfSignedTlsClientAuth,
}

// highSecurityProfileSigningAlgorithmKeys are the signing algorithm keys the
// high security profile narrows to its algorithms (PS256 and ES256).
var highSecurityProfileSigningAlgorithmKeys = []string{
	wicket.DiscoveryIdTokenSigningAlgorithmsSupported,
	wicket.DiscoveryRequestObjectSigningAlgorithmsSupported,
	wicket.DiscoveryBackchannelAuthenticationRequestSigningAlgValuesSupported,
	wicket.DiscoveryIntrospectionSigningAlgValuesSupported,
}

// ServeHighSecurityProfile records that the assembly enforces the high
// security profile. The handler then narrows the settled document to what
// the profile allows, see settleHighSecurityProfileAdvertisement.
func (h *DiscoveryHandler) ServeHighSecurityProfile() {
	h.servesHighSecurityProfile = true
}

// settleHighSecurityProfileAdvertisement narrows the filtered document to the
// values the high security profile allows: S256 PKCE only, the asymmetric
// token endpoint authentication methods only, the code response type only,
// no password or implicit grant, the iss authorization response parameter,
// and only PS256 and ES256 under the ID token, request object, CIBA request
// and introspection signing algorithm keys, a signing algorithm list left
// empty removing its key. It only removes values, except that the iss flag,
// which the profile turns on, is advertised as true. Host entries under
// names the generator does not write are left untouched, as by the other
// filters; the signing algorithm keys are never such entries while the
// profile is served (see keepSigningAlgorithms).
func settleHighSecurityProfileAdvertisement(filter *discoveryFilter) {
	filter.removeListValues(wicket.DiscoveryCodeChallengeMethodsSupported, func(value string) bool {
		return value != wicket.CodeChallengeMethodsSha256
	})
	filter.removeListValues(wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported, func(value string) bool {
		return !slices.Contains(highSecurityProfileAuthenticationMethods, value)
	})
	filter.removeListValues(wicket.DiscoveryResponseTypesSupported, func(value string) bool {
		return value != wicket.ResponseTypesCode
	})
	filter.removeListValues(wicket.DiscoveryGrantTypesSupported, func(value string) bool {
		return value == wicket.GrantTypePassword || value == wicket.GrantTypeImplicit
	})
	accepted := validators_impl.HighSecurityProfileSigningAlgorithms()
	for _, key := range highSecurityProfileSigningAlgorithmKeys {
		filter.keepSigningAlgorithms(key, accepted)
	}
	if _, ok := filter.document[wicket.DiscoveryAuthorizationResponseIssParameterSupported]; ok {
		filter.document[wicket.DiscoveryAuthorizationResponseIssParameterSupported] = true
	}
}

// keepSigningAlgorithms rebuilds the signing algorithm list under key with
// only the accepted algorithms; a list left empty, or a value that is not a
// list, removes the key. Every key it is called with is written by the
// generator or the handler (the CIBA request key is written from the request
// object validator while request objects need an asymmetric signature, which
// the profile implies), so a custom entry under the same name gets no host
// exemption here.
func (f *discoveryFilter) keepSigningAlgorithms(key string, accepted []string) {
	value, ok := f.document[key]
	if !ok {
		return
	}
	var kept []string
	switch values := value.(type) {
	case []string:
		for _, algorithm := range values {
			if slices.Contains(accepted, algorithm) && !slices.Contains(kept, algorithm) {
				kept = append(kept, algorithm)
			}
		}
	case []any:
		for _, entry := range values {
			if algorithm, ok := entry.(string); ok && slices.Contains(accepted, algorithm) && !slices.Contains(kept, algorithm) {
				kept = append(kept, algorithm)
			}
		}
	}
	if len(kept) == 0 {
		delete(f.document, key)
		return
	}
	f.document[key] = kept
}
