// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"slices"

	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
)

// BackchannelRequestSigningAlgorithmFeature is implemented by feature
// declarations that can report the JWS algorithms the server accepts for
// signed CIBA authentication requests (CIBA Core 1.0 section 7.1.1).
type BackchannelRequestSigningAlgorithmFeature interface {
	// BackchannelAuthenticationRequestSigningAlgorithms returns the
	// algorithms the server accepts for signed backchannel authentication
	// requests, or nil while signed requests are not enabled.
	BackchannelAuthenticationRequestSigningAlgorithms() []string
}

func backchannelAuthenticationRequestSigningAlgorithms(features validators.ClientFeatureDeclarations) []string {
	if features == nil {
		return nil
	}
	declared, ok := features.(BackchannelRequestSigningAlgorithmFeature)
	if !ok {
		return nil
	}
	return declared.BackchannelAuthenticationRequestSigningAlgorithms()
}

// validateBackchannelAuthenticationRequestSigningAlgorithm returns the
// configuration error of a client whose registered backchannel
// authentication request signing algorithm (CIBA Core 1.0 section 4) the
// server does not accept, or "" when none is registered or it is accepted.
func validateBackchannelAuthenticationRequestSigningAlgorithm(features validators.ClientFeatureDeclarations, client *storage_models.Client) string {
	algorithm := client.BackchannelAuthenticationRequestSigningAlgorithm
	if algorithm == "" {
		return ""
	}
	accepted := backchannelAuthenticationRequestSigningAlgorithms(features)
	if len(accepted) == 0 {
		return "client declares a backchannel authentication request signing algorithm but signed backchannel authentication requests are not enabled"
	}
	if !slices.Contains(accepted, algorithm) {
		return "client declares a backchannel authentication request signing algorithm the server does not accept"
	}
	return ""
}
