// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// userActiveQuestion is one call to IsActive: the user it named and who asked.
type userActiveQuestion struct {
	subject string
	caller  string
}

// lookupProfileService answers IsActive as a host with a user table does: it
// looks up the sub of the principal it is given. unknown is its answer for a
// principal that names nobody in the table. A double with one fixed answer
// would not notice a check that passes the wrong principal.
type lookupProfileService struct {
	active  map[string]bool
	unknown bool
	asked   []userActiveQuestion
	last    *models_contexts.IsActiveContext
}

func (s *lookupProfileService) GetProfileData(*models_contexts.ProfileDataRequestContext) {}

func (s *lookupProfileService) IsActive(ctx *models_contexts.IsActiveContext) {
	subject := ""
	if claim := ctx.Subject.FindFirst(wicket.JwtClaimTypesSubject); claim != nil {
		subject, _ = claim.Value.(string)
	}
	s.last = ctx
	s.asked = append(s.asked, userActiveQuestion{subject: subject, caller: ctx.Caller})
	active, known := s.active[subject]
	if !known {
		active = s.unknown
	}
	ctx.IsActive = active
}

// resultGrantValidator answers every custom grant with a result it builds.
type resultGrantValidator struct {
	result func() *validators_models.GrantValidationResult
}

func (v resultGrantValidator) GrantType() string { return "custom_grant" }

func (v resultGrantValidator) Validate(ctx *validators_contexts.ExtensionGrantValidationContext) error {
	ctx.Result = v.result()
	return nil
}

func TestExtensionGrantAsksAboutTheUserOfTheGrant(t *testing.T) {
	t.Parallel()

	forBob := func() *validators_models.GrantValidationResult {
		return validators_models.NewGrantValidationResult(
			validators_models.WithGrantValidationResultSubject("bob", "custom", time.Date(2026, 7, 8, 8, 0, 0, 0, time.UTC), nil, wicket.LocalIdentityProvider, nil),
		)
	}
	askedAboutBob := []userActiveQuestion{{subject: "bob", caller: wicket.ProfileIsActiveCallersExtensionGrantValidation}}

	for name, test := range map[string]struct {
		profile   *lookupProfileService
		result    func() *validators_models.GrantValidationResult
		wantErr   error
		wantAsked []userActiveQuestion
	}{
		"disabled user is refused by a host that lets unknown users pass": {
			profile:   &lookupProfileService{active: map[string]bool{"bob": false}, unknown: true},
			result:    forBob,
			wantErr:   wicket.TokenErrorsInvalidGrant,
			wantAsked: askedAboutBob,
		},
		"active user passes at a host that refuses unknown users": {
			profile:   &lookupProfileService{active: map[string]bool{"bob": true}, unknown: false},
			result:    forBob,
			wantAsked: askedAboutBob,
		},
		"grant without a user asks about nobody": {
			profile: &lookupProfileService{unknown: false},
			result: func() *validators_models.GrantValidationResult {
				return validators_models.NewGrantValidationResult()
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newTokenGrantFixture(t,
				withGrantExtensionValidators(resultGrantValidator{result: test.result}),
				withGrantProfile(test.profile),
			)
			result, err := f.validator.ValidateRequest(context.Background(), url.Values{
				wicket.TokenRequestGrantType: {"custom_grant"},
				wicket.TokenRequestScope:     {"resource"},
			}, grantTestSecretResult(t, "customgrantclient"))
			if err != nil {
				t.Fatalf("validate: %v", err)
			}
			if !reflect.DeepEqual(test.profile.asked, test.wantAsked) {
				t.Errorf("IsActive was asked %+v, want %+v", test.profile.asked, test.wantAsked)
			}
			if test.wantErr == nil && result.Error != nil {
				t.Errorf("result error = %v, want success", result.Error)
			}
			if test.wantErr != nil && !errors.Is(result.Error, test.wantErr) {
				t.Errorf("result error = %v, want %v", result.Error, test.wantErr)
			}
		})
	}
}
