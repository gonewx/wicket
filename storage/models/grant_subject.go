// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
)

// The methods below name the subject a grant record belongs to. The removals
// by subject of the storage ports match on them, and an adapter fills its
// subject column with them. All of them take the first sub claim, as
// RefreshToken.SubjectId does, so every record issued for one principal names
// the same subject.

// SubjectId returns the subject the code was issued for: the string value of
// the first sub claim of Subject, or "" when there is none.
func (c *AuthorizationCode) SubjectId() string {
	if c == nil {
		return ""
	}
	return stringValue(c.Subject.FindFirst(wicket.JwtClaimTypesSubject))
}

// SubjectId returns the subject that approved the device code: the string
// value of the first sub claim of Subject, or "" when there is none, as for a
// device code nobody has approved yet.
func (c *DeviceCode) SubjectId() string {
	if c == nil {
		return ""
	}
	return stringValue(c.Subject.FindFirst(wicket.JwtClaimTypesSubject))
}

// GrantSubjectId returns the user the request belongs to: the string value of
// the first sub claim of Subject, or "" when there is none, as for a request
// whose user the host only names when it approves it. The SubjectId field is
// something else: it usually holds the login hint the client sent.
func (r *BackchannelAuthenticationRequest) GrantSubjectId() string {
	if r == nil {
		return ""
	}
	return stringValue(r.Subject.FindFirst(wicket.JwtClaimTypesSubject))
}

// GrantSubjectId returns the subject the token was issued for: the string
// value of the first sub claim in Claims, or "" when there is none. It differs
// from SubjectId, which returns "" for a token that carries more than one sub
// claim: a token stored for a principal with several sub claims would then
// belong to nobody, and a removal by subject would miss it.
func (t *Token) GrantSubjectId() string {
	if t == nil {
		return ""
	}
	for _, claim := range t.Claims {
		if claim != nil && claim.Type == wicket.JwtClaimTypesSubject {
			return stringValue(claim)
		}
	}
	return ""
}

func stringValue(claim *claims.Claim) string {
	if claim == nil {
		return ""
	}
	value, _ := claim.Value.(string)
	return value
}
