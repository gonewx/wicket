// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/storeerr"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// leavesOutAuthorized reports whether scopes, unless there are none, lacks a
// scope the refresh token of request authorizes.
func leavesOutAuthorized(request *validators_models.ValidatedTokenRequest, scopes []string) bool {
	return len(scopes) > 0 && slices.ContainsFunc(request.RefreshToken.AuthorizedScopes, func(scope string) bool {
		return scope != "" && scope != wicket.StandardScopesOfflineAccess && !slices.Contains(scopes, scope)
	})
}

// accessTokenToKeep returns the access token model later refreshes start
// from: created, unless it lacks an authorized scope, because the request
// asked for less or because a scope is withdrawn for now. Later refreshes may
// be granted that scope again, so what was saved before, possibly nothing,
// then stays.
func accessTokenToKeep(request *validators_models.ValidatedTokenRequest, created, saved *storage_models.Token) *storage_models.Token {
	if leavesOutAuthorized(request, request.RequestedScopes) {
		return saved
	}
	return created
}

// keepAccessToken stores token, if there is one, in the refresh token of
// request for the resource the request names.
func keepAccessToken(request *validators_models.ValidatedTokenRequest, token *storage_models.Token) {
	if token != nil {
		request.RefreshToken.SetAccessToken(token, request.RequestedResourceGap)
	}
}

// refreshReturnsIdentityToken reports whether openid was authorized and is
// granted to this request too.
func refreshReturnsIdentityToken(request *validators_models.ValidatedTokenRequest) bool {
	return slices.Contains(request.RefreshToken.AuthorizedScopes, wicket.StandardScopesOpenId) &&
		slices.ContainsFunc(request.ValidatedResources.Resources.IdentityResources(), func(identity *storage_models.IdentityResource) bool {
			return identity.Name == wicket.StandardScopesOpenId
		})
}

// grantedAudiences returns audiences without the API resources that own a
// scope the refresh token was authorized for but none that is granted to
// request. Anything else, such as an audience the host wrote, is kept, and so
// is a resource that has become isolated, unless the request itself left its
// scopes out. Selecting a resource leaves no scope out: the saved token is the
// one of that resource.
func (g *TokenResponseGenerator) grantedAudiences(ctx context.Context, request *validators_models.ValidatedTokenRequest, audiences []string) ([]string, error) {
	if !leavesOutAuthorized(request, request.RequestedScopes) || len(audiences) == 0 || g.resources == nil {
		return slices.Clone(audiences), nil
	}
	granted := request.ValidatedResources.RawScopeValues()
	lost := slices.DeleteFunc(slices.Clone(request.RefreshToken.AuthorizedScopes), func(scope string) bool { return slices.Contains(granted, scope) })
	found, err := g.resources.FindApiResourcesByName(ctx, audiences)
	if err != nil {
		return nil, storeerr.Wrap("reissue access token: find API resources", err)
	}
	narrowed := leavesOutAuthorized(request, utils.ParseScopesString(request.Raw.Get(wicket.TokenRequestScope)))
	kept := slices.Clone(audiences)
	for _, resource := range found {
		if resource == nil || resource.Resource == nil {
			continue
		}
		owns := func(scope string) bool { return slices.Contains(resource.Scopes, scope) }
		if (narrowed || !resource.RequireResourceGap) && slices.ContainsFunc(lost, owns) && !slices.ContainsFunc(granted, owns) {
			kept = slices.DeleteFunc(kept, func(name string) bool { return name == resource.Name })
		}
	}
	return kept, nil
}
