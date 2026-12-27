// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

// keyMaterialServiceFromProvider builds the key material service, which leaves
// out the keys that cannot be used, see signing_keys.go, and binds it to the
// high security profile. The profile is looked up on every read, so a
// service resolved before the host enables the profile obeys it too.
func keyMaterialServiceFromProvider(p godi.Provider) services.KeyMaterialService {
	config := godi.GetRequired[*ServerConfig](p)
	logger := godi.GetRequired[*slog.Logger](p)
	service := services_impl.NewKeyMaterialService(
		godi.GetRequired[[]storage.SigningCredentialStore](p),
		godi.GetRequired[[]storage.ValidationKeysStore](p),
		godi.GetRequired[*keymgmt.Manager](p),
		logger,
	)
	// Every part of an endpoint resolves a service of its own.
	service.ShareSelections(config)
	service.RestrictSigningAlgorithms(func(algorithm string) bool {
		return config.permitsSigningAlgorithm(algorithm, logger)
	})
	service.RestrictKeys(func(credential *tokens.SigningCredentials) bool {
		return config.usesCredential(credential, logger)
	}, func(key *models.SecurityKeyInfo) bool {
		return config.usesValidationKey(key, logger)
	})
	return service
}

// permitsSigningAlgorithm reports whether the server may sign with algorithm:
// any while the high security profile is off, PS256 and ES256 while it is on.
// The first refusal of an algorithm is logged, later ones are not: anonymous
// requests lead here as well.
func (c *ServerConfig) permitsSigningAlgorithm(algorithm string, logger *slog.Logger) bool {
	if !c.HighSecurityProfileEnabled() || slices.Contains(highSecurityProfileSigningAlgorithms, algorithm) {
		return true
	}
	if _, reported := c.withheldSigningAlgorithms.LoadOrStore(algorithm, struct{}{}); !reported {
		logger.Warn("signing credential withheld: its algorithm is not permitted",
			slog.String("algorithm", algorithm),
			slog.Any("permitted", highSecurityProfileSigningAlgorithms))
	}
	return false
}
