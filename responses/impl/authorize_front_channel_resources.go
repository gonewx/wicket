// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// frontChannelResources returns what an access token issued from the
// authorization endpoint reaches: the same as a token request that names no
// resource, so no API resource that requires to be named. It fails with
// invalid_target when no scope but offline_access is left, as a token without
// scope cannot be told to the client.
func frontChannelResources(granted *validators_models.ResourceValidationResult) (*validators_models.ResourceValidationResult, error) {
	filtered := granted.FilterByResourceGap("")
	if !utils.AnyPred(filtered.RawScopeValues(), func(scope string) bool { return scope != wicket.StandardScopesOfflineAccess }) {
		return nil, wicket.AuthorizeErrorsInvalidTarget
	}
	return filtered, nil
}
