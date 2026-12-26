// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package tokenclaims selects the claims an access token or an identity token
// carries. A subject's claims fall into three groups:
//
//   - authentication claims (sub, auth_time, acr, amr) are always kept;
//   - claims the server itself writes (iss, aud, scope, cnf, nonce, ...) are
//     never taken from a subject, even when a resource registers their name;
//   - every other claim is kept only when a granted resource registers its
//     name, compared exactly, in UserClaims.
//
// The session id (sid) belongs to none of them: the token service decides it.
// No function changes its arguments, and the order of the claims is kept.
package tokenclaims

import (
	"slices"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

var authenticationClaims = []string{
	wicket.JwtClaimTypesSubject,
	wicket.JwtClaimTypesAuthenticationTime,
	wicket.JwtClaimTypesAuthenticationContextClassReference,
	wicket.JwtClaimTypesAuthenticationMethod,
}

var serverClaims = []string{
	wicket.JwtClaimTypesIssuer,
	wicket.JwtClaimTypesAudience,
	wicket.JwtClaimTypesExpiration,
	wicket.JwtClaimTypesIssuedAt,
	wicket.JwtClaimTypesNotBefore,
	wicket.JwtClaimTypesJwtId,
	wicket.JwtClaimTypesClientId,
	wicket.JwtClaimTypesScope,
	wicket.JwtClaimTypesConfirmation,
	wicket.JwtClaimTypesNonce,
	wicket.JwtClaimTypesAccessTokenHash,
	wicket.JwtClaimTypesAuthorizationCodeHash,
	wicket.JwtClaimTypesStateHash,
	wicket.JwtClaimTypesAuthorizedParty,
	wicket.JwtClaimTypesReferenceTokenId,
}

// ForAccessToken returns the subject claims an access token for resources
// carries: the authentication claims and those the granted API resources and
// API scopes register.
func ForAccessToken(subject []*claims.Claim, resources *validators_models.ResourceValidationResult) []*claims.Claim {
	var registered []string
	if resources != nil && resources.Resources != nil {
		for _, resource := range resources.Resources.ApiResources() {
			if resource != nil {
				registered = appendUserClaims(registered, resource.Resource)
			}
		}
		for _, scope := range resources.Resources.ApiScopes() {
			if scope != nil {
				registered = appendUserClaims(registered, scope.Resource)
			}
		}
	}
	return selectRegistered(subject, registered)
}

// ForIdentityToken returns the subject claims an identity token for resources
// carries: the authentication claims and those the granted identity resources
// register.
func ForIdentityToken(subject []*claims.Claim, resources *validators_models.ResourceValidationResult) []*claims.Claim {
	var registered []string
	if resources != nil && resources.Resources != nil {
		for _, resource := range resources.Resources.IdentityResources() {
			if resource != nil {
				registered = appendUserClaims(registered, resource.Resource)
			}
		}
	}
	return selectRegistered(subject, registered)
}

func appendUserClaims(registered []string, resource *storage_models.Resource) []string {
	if resource == nil {
		return registered
	}
	return append(registered, resource.UserClaims...)
}

func selectRegistered(subject []*claims.Claim, registered []string) []*claims.Claim {
	return where(WithoutServerClaims(subject), func(claim *claims.Claim) bool {
		return slices.Contains(authenticationClaims, claim.Type) ||
			claim.Type != "" && slices.Contains(registered, claim.Type)
	})
}

// WithoutNil returns list without its nil elements.
func WithoutNil(list []*claims.Claim) []*claims.Claim {
	return where(list, func(*claims.Claim) bool { return true })
}

// WithoutServerClaims returns list without the claims only the server writes
// and without the session id.
func WithoutServerClaims(list []*claims.Claim) []*claims.Claim {
	return where(list, func(claim *claims.Claim) bool {
		return claim.Type != wicket.JwtClaimTypesSessionId && !slices.Contains(serverClaims, claim.Type)
	})
}

// WithSessionId returns selected with the session id claims of subject added.
// Claims selected from subject as they are keep their order around them.
func WithSessionId(selected, subject []*claims.Claim) []*claims.Claim {
	out := make([]*claims.Claim, 0, len(selected)+1)
	next := 0
	for _, claim := range subject {
		switch {
		case claim == nil:
		case claim.Type == wicket.JwtClaimTypesSessionId:
			out = append(out, claim)
		case next < len(selected) && selected[next] == claim:
			out = append(out, claim)
			next++
		}
	}
	return append(out, selected[next:]...)
}

// Reissuable returns the claims of saved, stored with a refresh token, that an
// access token issued from them carries: the authentication claims, sid,
// client_id and scope as saved, and of the others those released holds as
// well, their values compared as JSON. It never adds a claim.
func Reissuable(saved, released []*claims.Claim) []*claims.Claim {
	return where(saved, func(claim *claims.Claim) bool {
		switch claim.Type {
		case wicket.JwtClaimTypesSessionId, wicket.JwtClaimTypesClientId, wicket.JwtClaimTypesScope:
			return true
		}
		if slices.Contains(authenticationClaims, claim.Type) {
			return true
		}
		return !slices.Contains(serverClaims, claim.Type) &&
			slices.ContainsFunc(released, func(other *claims.Claim) bool { return sameClaim(claim, other) })
	})
}

// introspectionMembers are the members of an introspection response that say
// something about the token or its bearer (RFC 7662 section 2.2, RFC 8693
// sections 4.1 and 4.4).
var introspectionMembers = []string{"active", "username", "token_type", wicket.JwtClaimTypesActor, wicket.JwtClaimTypesMayAct}

// ClientMayName reports whether a client may name a claim of its access tokens
// claimType. The authentication claims, the claims the server writes, sid and
// the members of an introspection response are not open to it, in upper or lower
// case: encoding/json and others that read a token take Sub for sub.
func ClientMayName(claimType string) bool {
	reserves := func(names []string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, claimType) })
	}
	return claimType != "" && !strings.EqualFold(claimType, wicket.JwtClaimTypesSessionId) &&
		!reserves(authenticationClaims) && !reserves(serverClaims) && !reserves(introspectionMembers)
}

func where(list []*claims.Claim, keep func(*claims.Claim) bool) []*claims.Claim {
	out := make([]*claims.Claim, 0, len(list))
	for _, claim := range list {
		if claim != nil && keep(claim) {
			out = append(out, claim)
		}
	}
	return out
}
