// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/gonewx/wicket"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models"
)

// BasicAuthenticationSecretParser Parses a Basic Authentication header
type BasicAuthenticationSecretParser struct {
	logger  *slog.Logger
	options *config_options.WicketOptions
}

func NewBasicAuthenticationSecretParser(
	logger *slog.Logger,
	options *config_options.WicketOptions,
) *BasicAuthenticationSecretParser {
	return &BasicAuthenticationSecretParser{
		logger:  logger,
		options: options,
	}
}

// Tries to find the best secret on the context that can be used for authentication
func (p *BasicAuthenticationSecretParser) Parse(request *http.Request) (*models.ParsedSecret, error) {
	p.logger.Debug("Start parsing Basic Authentication secret")

	authorizationHeader := request.Header.Get("Authorization")
	if authorizationHeader == "" {
		return nil, nil
	}

	if len(authorizationHeader) < 6 || !strings.EqualFold(authorizationHeader[:6], "Basic ") {
		return nil, nil
	}

	parameter := authorizationHeader[6:]
	parameter = strings.TrimLeft(parameter, " ")

	pair, err := base64.StdEncoding.DecodeString(parameter)
	if err != nil {
		p.logger.Warn("Malformed Basic Authentication credential.")
		return nil, err
	}

	encodedId, encodedSecret, found := strings.Cut(string(pair), ":")
	if !found {
		p.logger.Warn("Malformed Basic Authentication credential.")
		return nil, err
	}

	// RFC 6749 section 2.3.1: both values are form-urlencoded.
	clientId, idErr := url.QueryUnescape(encodedId)
	secret, secretErr := url.QueryUnescape(encodedSecret)
	if idErr != nil || secretErr != nil {
		p.logger.Warn("Malformed Basic Authentication credential: the client id or secret is not form-urlencoded.")
		return nil, nil
	}

	if clientId == "" {
		p.logger.Debug("No Basic Authentication secret found")
		return nil, nil
	}

	if len(clientId) > p.options.InputLengthRestrictions.ClientId {
		p.logger.Error("Client ID exceeds maximum length.")
		return nil, nil
	}

	if secret != "" {
		if len(secret) > p.options.InputLengthRestrictions.ClientSecret {
			p.logger.Error("Client secret exceeds maximum length.")
			return nil, nil
		}

		parsedSecret := &models.ParsedSecret{
			Id:         clientId,
			Credential: secret,
			Type:       wicket.ParsedSecretTypesSharedSecret,
		}

		return parsedSecret, nil
	} else {
		// client secret is optional
		p.logger.Debug("client id without secret found")

		parsedSecret := &models.ParsedSecret{
			Id:   clientId,
			Type: wicket.ParsedSecretTypesNoSecret,
		}

		return parsedSecret, nil
	}
}

// Returns the authentication method name that this parser implements
func (p *BasicAuthenticationSecretParser) AuthenticationMethod() string {
	return wicket.EndpointAuthenticationMethodsBasicAuthentication
}

// Decode decodes an application/x-www-form-urlencoded value, the encoding RFC
// 6749 section 2.3.1 gives the client id and the secret. It returns "" for a
// value that is not validly encoded.
func (p *BasicAuthenticationSecretParser) Decode(value string) string {
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return ""
	}
	return decoded
}
