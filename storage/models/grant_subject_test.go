// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
)

func subjectClaim(value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(value))
}

func otherClaim(claimType, value string) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

func identityWith(list ...*claims.Claim) *claims.ClaimsIdentity {
	return claims.NewClaimsIdentity(claims.WithAuthenticationType("test"), claims.WithClaims(list))
}

func principalWith(identities ...*claims.ClaimsIdentity) *claims.ClaimsPrincipal {
	return &claims.ClaimsPrincipal{Identities: identities}
}

func TestGrantSubjectId(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		subject *claims.ClaimsPrincipal
		want    string
	}{
		"no principal":                      {nil, ""},
		"no identity":                       {principalWith(), ""},
		"no sub claim":                      {principalWith(identityWith(otherClaim("name", "alice"))), ""},
		"one sub claim":                     {principalWith(identityWith(otherClaim("name", "alice"), subjectClaim("a"))), "a"},
		"value is kept as it is":            {principalWith(identityWith(subjectClaim(" A "))), " A "},
		"first of two in one identity":      {principalWith(identityWith(subjectClaim("a"), subjectClaim("b"))), "a"},
		"same sub in two identities":        {principalWith(identityWith(subjectClaim("a")), identityWith(subjectClaim("a"))), "a"},
		"different subs in two identities":  {principalWith(identityWith(subjectClaim("a")), identityWith(subjectClaim("b"))), "a"},
		"sub only in the second identity":   {principalWith(identityWith(otherClaim("name", "x")), identityWith(subjectClaim("b"))), "b"},
		"first sub is not a string":         {principalWith(identityWith(subjectClaim(7), subjectClaim("b"))), ""},
		"nil claim in front is passed over": {principalWith(identityWith(nil, subjectClaim("a"))), "a"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := (&AuthorizationCode{Subject: test.subject}).SubjectId(); got != test.want {
				t.Errorf("AuthorizationCode.SubjectId() = %q, want %q", got, test.want)
			}
			if got := (&DeviceCode{Subject: test.subject}).SubjectId(); got != test.want {
				t.Errorf("DeviceCode.SubjectId() = %q, want %q", got, test.want)
			}
			// The refresh token and the reference token of one principal must
			// name the same subject, or a removal by subject reaches only one.
			if got := (&RefreshToken{Subject: test.subject}).SubjectId(); got != test.want {
				t.Errorf("RefreshToken.SubjectId() = %q, want %q", got, test.want)
			}
			// A CIBA request also has a SubjectId field, which holds the login
			// hint and must not show through.
			if got := (&BackchannelAuthenticationRequest{SubjectId: "alice@example.com", Subject: test.subject}).GrantSubjectId(); got != test.want {
				t.Errorf("BackchannelAuthenticationRequest.GrantSubjectId() = %q, want %q", got, test.want)
			}
			token := &Token{Claims: test.subject.Claims()}
			if got := token.GrantSubjectId(); got != test.want {
				t.Errorf("Token.GrantSubjectId() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestGrantSubjectIdOfNilRecord(t *testing.T) {
	t.Parallel()

	if got := (*AuthorizationCode)(nil).SubjectId(); got != "" {
		t.Errorf("nil AuthorizationCode: %q, want empty", got)
	}
	if got := (*DeviceCode)(nil).SubjectId(); got != "" {
		t.Errorf("nil DeviceCode: %q, want empty", got)
	}
	if got := (*BackchannelAuthenticationRequest)(nil).GrantSubjectId(); got != "" {
		t.Errorf("nil BackchannelAuthenticationRequest: %q, want empty", got)
	}
	if got := (*Token)(nil).GrantSubjectId(); got != "" {
		t.Errorf("nil Token: %q, want empty", got)
	}
}
