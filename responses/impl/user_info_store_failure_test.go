// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	test_common "github.com/gonewx/wicket/test/common"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// A resource store failure fails the userinfo request instead of answering
// a response that has lost the user's claims.
func TestUserInfoResponseReportsAResourceStoreFailure(t *testing.T) {
	t.Parallel()

	const scope = "scope-secret-5e"
	logger, logs := generatorsRedactionLog()
	store := &storeerrecho.ResourceStore{Fail: storeerrecho.Only("FindIdentityResourcesByScope")}
	validation := validators_models.NewTokenValidationResult()
	validation.Client = storage_models.NewClient()
	validation.Claims = []*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesScope), claims.WithClaimValue(scope))}

	response, err := NewUserInfoResponseGenerator(logger, test_common.NewMockProfileService(), store).Handle(context.Background(),
		&validators_models.UserInfoRequestValidationResult{TokenValidationResult: validation, Subject: claims.NewClaimsPrincipal()})
	if response != nil {
		t.Fatalf("response = %v, want none", response)
	}
	assertGeneratorsRedacted(t, err, logs)
	if leaks := storeerrecho.Leaks(err.Error(), scope); len(leaks) > 0 {
		t.Fatalf("error carries %q", leaks)
	}
}
