// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
)

type RefreshTokenCreationRequest struct {
	Client                 *storage_models.Client
	Subject                *claims.ClaimsPrincipal
	Description            string
	AuthorizedScopes       []string
	AuthorizedResourceGaps []string
	AccessToken            *storage_models.Token
	RequestedResourceGap   string
}

type RefreshTokenUpdateRequest struct {
	Handle       string
	Client       *storage_models.Client
	RefreshToken *storage_models.RefreshToken
	// AccessToken is the access token to save for RequestedResourceGap, not
	// always the one issued. It is nil when there is none to save: no token
	// was saved for the resource yet, and the new one lacks a scope the
	// refresh token authorizes, because the request narrowed the scope or a
	// scope is withdrawn. RefreshToken then has to be saved as it is.
	AccessToken          *storage_models.Token
	RequestedResourceGap string
	// MustUpdate tells that the access token was assembled anew. The refresh
	// token service of the server writes the record in any case and does not
	// read it.
	MustUpdate bool
}
