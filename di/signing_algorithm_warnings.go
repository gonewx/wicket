// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/tokens"
)

// algorithmRequirement is the list of signing algorithms something declared
// accepts.
type algorithmRequirement struct {
	message string
	subject slog.Attr
	listed  []string
}

// warnSigningAlgorithms names every declared client and API resource whose
// algorithm list no signing credential satisfies. It is a warning only: a
// credential may still be added while the server runs. reads is what the stores
// of the host answered; when one of them failed or was late only that is said,
// as the missing credential may be the one that matters.
func (c *ServerConfig) warnSigningAlgorithms(logger *slog.Logger, keyManagement keymgmt.Config, reads []signingCredentialRead) {
	required := c.signingAlgorithmRequirements()
	available := []string{keyManagement.DefaultAlgorithm}
	if !keyManagement.Enabled {
		var credentials []*tokens.SigningCredentials
		for _, read := range reads {
			if read.err != nil {
				logger.Warn("the signing credentials could not be read, so neither their keys, the algorithm lists nor the default credential were checked", storeerr.Attr(read.err))
				return
			}
			if read.credential != nil {
				credentials = append(credentials, read.credential)
			}
		}
		credentials = c.permittedSigningCredentials(credentials)
		available = signingAlgorithmsOf(credentials)
		warnDefaultSigningCredential(logger, credentials, available)
	}
	for _, requirement := range required {
		if !slices.ContainsFunc(requirement.listed, func(algorithm string) bool { return slices.Contains(available, algorithm) }) {
			logger.Warn(requirement.message, requirement.subject,
				slog.Any("required", requirement.listed), slog.Any("available", available))
		}
	}
}

// signingAlgorithmRequirements returns the algorithm lists of the declared
// clients and API resources. A list without a name in it restricts nothing.
func (c *ServerConfig) signingAlgorithmRequirements() []algorithmRequirement {
	var required []algorithmRequirement
	add := func(message string, subject slog.Attr, algorithms []string) {
		listed := slices.DeleteFunc(slices.Clone(algorithms), func(algorithm string) bool { return algorithm == "" })
		if len(listed) > 0 {
			required = append(required, algorithmRequirement{message: message, subject: subject, listed: listed})
		}
	}
	for _, client := range c.Clients() {
		if client != nil {
			add("a client requires a signing algorithm that no signing key has; requests for its identity tokens fail until a key of it exists",
				slog.String("clientId", client.ClientId), client.AllowedIdentityTokenSigningAlgorithms)
		}
	}
	for _, resource := range c.ApiResources() {
		if resource != nil && resource.Resource != nil {
			add("an API resource requires a signing algorithm that no signing key has; requests for its JWT access tokens (not reference tokens) fail until a key of it exists",
				slog.String("apiResource", resource.Name), resource.AllowedAccessTokenSigningAlgorithms)
		}
	}
	return required
}

// warnDefaultSigningCredential tells which of several credentials signs by
// default. Up to v0.23.0 it was the one with the smallest key id, so the order
// of the stores had no meaning and may not be what the host wants. The warning
// is there for the transition and goes with the next major version.
func warnDefaultSigningCredential(logger *slog.Logger, credentials []*tokens.SigningCredentials, algorithms []string) {
	if len(credentials) == 0 {
		return
	}
	first := credentials[0]
	former := slices.MinFunc(credentials, func(a, b *tokens.SigningCredentials) int { return strings.Compare(a.Kid, b.Kid) })
	if former.Kid != first.Kid {
		logger.Warn("the signing credential of the first store signs by default; up to v0.23.0 it was the one with the smallest key id. Make sure its public key is published",
			slog.String("kid", first.Kid), slog.String("algorithm", first.Algorithm),
			slog.String("formerKid", former.Kid), slog.String("formerAlgorithm", former.Algorithm))
	}
	if len(algorithms) > 1 {
		logger.Info("the signing credentials have several algorithms; tokens no algorithm list applies to are signed with the default one",
			slog.String("defaultAlgorithm", first.Algorithm), slog.Any("available", algorithms))
	}
}

// permittedSigningCredentials leaves out what the high security profile does
// not sign with.
func (c *ServerConfig) permittedSigningCredentials(credentials []*tokens.SigningCredentials) []*tokens.SigningCredentials {
	if !c.HighSecurityProfileEnabled() {
		return credentials
	}
	return slices.DeleteFunc(credentials, func(credential *tokens.SigningCredentials) bool {
		return !slices.Contains(highSecurityProfileSigningAlgorithms, credential.Algorithm)
	})
}

// signingAlgorithmsOf returns the algorithms of credentials, in their order and
// each once.
func signingAlgorithmsOf(credentials []*tokens.SigningCredentials) []string {
	algorithms := []string{}
	for _, credential := range credentials {
		if !slices.Contains(algorithms, credential.Algorithm) {
			algorithms = append(algorithms, credential.Algorithm)
		}
	}
	return algorithms
}
