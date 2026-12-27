// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package common

import (
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
)

// SubjectAddingProfile issues sub claims besides those of the profile service
// it wraps.
type SubjectAddingProfile struct {
	services.ProfileService
	Subjects []any
}

func (s *SubjectAddingProfile) GetProfileData(ctx *contexts.ProfileDataRequestContext) {
	s.ProfileService.GetProfileData(ctx)
	for _, subject := range s.Subjects {
		ctx.IssuedClaims = append(ctx.IssuedClaims, claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subject)))
	}
}

// AddedSubjectsCase is a list of sub values a profile service adds, and
// whether the userinfo endpoint accepts it.
type AddedSubjectsCase struct {
	Subjects []any
	Accepted bool
}

// AddedSubjects returns the cases for a token issued for subject.
func AddedSubjects(subject string) map[string]AddedSubjectsCase {
	return map[string]AddedSubjectsCase{
		"none":               {nil, true},
		"the same":           {[]any{subject}, true},
		"the same twice":     {[]any{subject, subject}, true},
		"another":            {[]any{"eve"}, false},
		"a number":           {[]any{818727}, false},
		"the same, another":  {[]any{subject, "eve"}, false},
		"another, the same":  {[]any{"eve", subject}, false},
		"two others":         {[]any{"eve", "mallory"}, false},
		"the same, a number": {[]any{subject, 818727}, false},
	}
}
