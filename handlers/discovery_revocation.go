// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"reflect"

	"github.com/gonewx/wicket"
)

// The keys that name how a client authenticates at the revocation endpoint
// (RFC 8414 section 2). Without the first, client_secret_basic is assumed.
const (
	revocationAuthenticationMethods           = "revocation_endpoint_auth_methods_supported"
	revocationAuthenticationSigningAlgorithms = "revocation_endpoint_auth_signing_alg_values_supported"
)

// settleRevocationAuthenticationAdvertisement repeats the authentication
// entries of the token endpoint for the revocation endpoint, which
// authenticates clients with the same validator. An entry of the host with one
// of these names is replaced, or dropped when there is nothing to repeat.
func settleRevocationAuthenticationAdvertisement(document map[string]any) {
	_, advertised := document[wicket.DiscoveryRevocationEndpoint]
	for key, source := range map[string]string{
		revocationAuthenticationMethods:           wicket.DiscoveryTokenEndpointAuthenticationMethodsSupported,
		revocationAuthenticationSigningAlgorithms: wicket.DiscoveryTokenEndpointAuthSigningAlgorithmsSupported,
	} {
		delete(document, key)
		if value, ok := document[source]; ok && advertised {
			document[key] = value
		}
	}
}

// removeEmptyLists drops the entries whose value is an empty list, which must
// not be in the metadata (RFC 8414 section 3.2).
func removeEmptyLists(document map[string]any) {
	for key, value := range document {
		if list := reflect.ValueOf(value); list.Kind() == reflect.Slice && list.Len() == 0 {
			delete(document, key)
		}
	}
}
