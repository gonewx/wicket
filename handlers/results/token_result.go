// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package results

import (
	"net/http"

	responses_models "github.com/gonewx/wicket/responses/models"
)

type TokenResult struct {
	Response *responses_models.TokenResponse
}

func NewTokenResult(
	response *responses_models.TokenResponse,
) *TokenResult {
	return &TokenResult{
		Response: response,
	}
}

func (tr *TokenResult) Execute(w http.ResponseWriter, r *http.Request) error {
	HttpRespSetNoCache(w)

	dto := make(map[string]interface{}, len(tr.Response.Custom)+6)
	for key, value := range tr.Response.Custom {
		dto[key] = value
	}
	// Custom entries never replace the parameters written below, nor stand in
	// for a token that was not issued or an error that did not occur.
	for _, name := range []string{"id_token", "refresh_token", "error", "error_description", "error_uri"} {
		delete(dto, name)
	}
	// RFC 6749 section 5.1: a token that was not issued is left out.
	if tr.Response.IdentityToken != "" {
		dto["id_token"] = tr.Response.IdentityToken
	}
	dto["access_token"] = tr.Response.AccessToken
	if tr.Response.RefreshToken != "" {
		dto["refresh_token"] = tr.Response.RefreshToken
	}
	dto["expires_in"] = tr.Response.AccessTokenLifetime
	tokenType := tr.Response.TokenType
	if tokenType == "" {
		tokenType = responses_models.BearerTokenType
	}
	dto["token_type"] = tokenType
	dto["scope"] = tr.Response.Scope

	return HttpRespWriteJson(w, dto, "")
}
