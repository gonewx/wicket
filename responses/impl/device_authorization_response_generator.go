// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// DeviceAuthorizationResponseGenerator The device authorization response generator
type DeviceAuthorizationResponseGenerator struct {
	options               *config_options.WicketOptions
	userCodeService       services.UserCodeService
	deviceFlowCodeService services.DeviceFlowCodeService
	clock                 services.SystemClock
	logger                *slog.Logger
}

func NewDeviceAuthorizationResponseGenerator(
	options *config_options.WicketOptions,
	userCodeService services.UserCodeService,
	deviceFlowCodeService services.DeviceFlowCodeService,
	clock services.SystemClock,
	logger *slog.Logger,
) *DeviceAuthorizationResponseGenerator {
	return &DeviceAuthorizationResponseGenerator{
		options:               options,
		userCodeService:       userCodeService,
		deviceFlowCodeService: deviceFlowCodeService,
		clock:                 clock,
		logger:                logger,
	}
}

// Processes the response.
func (g *DeviceAuthorizationResponseGenerator) Handle(ctx context.Context, validationResult *validators_models.DeviceAuthorizationRequestValidationResult, baseUrl string) (*responses_models.DeviceAuthorizationResponse, error) {
	if validationResult == nil {
		return nil, fmt.Errorf("validationResult is nil")
	}
	if validationResult.ValidatedRequest.Client == nil {
		return nil, fmt.Errorf("validatedRequest.Client is nil")
	}
	if strings.TrimSpace(baseUrl) == "" {
		return nil, fmt.Errorf("baseUrl is empty")
	}

	g.logger.Debug("Creating response for device authorization request")

	response := &responses_models.DeviceAuthorizationResponse{}

	userCodeType := g.options.DeviceFlow.DefaultUserCodeType

	if validationResult.ValidatedRequest.Client.UserCodeType != "" {
		userCodeType = validationResult.ValidatedRequest.Client.UserCodeType
	}
	// generate user_code
	userCodeGenerator := g.userCodeService.GetGenerator(userCodeType)

	retryCount := 0

	for {
		userCode := userCodeGenerator.Generate()

		deviceCode, err := g.deviceFlowCodeService.FindByUserCode(ctx, userCode)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			// infrastructure failure: do not treat as "available"
			return nil, fmt.Errorf("checking device flow user code uniqueness: %w", err)
		}
		if err != nil || deviceCode == nil {
			response.UserCode = userCode
			break
		}

		retryCount++
		if retryCount >= userCodeGenerator.GetRetryLimit() {
			break
		}
	}

	if response.UserCode == "" {
		return nil, fmt.Errorf("Unable to create unique device flow user code")
	}

	// generate verification URIs
	response.VerificationUri = g.options.UserInteraction.DeviceVerificationUrl
	if utils.IsLocalUrl(response.VerificationUri) {
		// if url is relative, parse absolute URL
		response.VerificationUri = utils.RemoveTrailingSlash(baseUrl) + g.options.UserInteraction.DeviceVerificationUrl
	}

	if strings.TrimSpace(g.options.UserInteraction.DeviceVerificationUserCodeParameter) != "" {
		// set the user code on the existing query; fall back to plain
		// concatenation when the URI or its query does not parse
		if u, err := url.Parse(response.VerificationUri); err == nil {
			if query, err := url.ParseQuery(u.RawQuery); err == nil {
				query.Set(g.options.UserInteraction.DeviceVerificationUserCodeParameter, response.UserCode)
				u.RawQuery = query.Encode()
				response.VerificationUriComplete = u.String()
			}
		}
		if response.VerificationUriComplete == "" {
			// DW-502: when the part before the first '#' already has a query,
			// append with '&' before the fragment, keeping the query bytes as-is
			if base, fragment, hasFragment := strings.Cut(response.VerificationUri, "#"); strings.Contains(base, "?") {
				response.VerificationUriComplete = base + "&" +
					url.QueryEscape(g.options.UserInteraction.DeviceVerificationUserCodeParameter) + "=" +
					url.QueryEscape(response.UserCode)
				if hasFragment {
					response.VerificationUriComplete += "#" + fragment
				}
			} else {
				response.VerificationUriComplete = fmt.Sprintf("%s?%s=%s",
					response.VerificationUri,
					url.QueryEscape(g.options.UserInteraction.DeviceVerificationUserCodeParameter),
					url.QueryEscape(response.UserCode))
			}
		}
	}

	// expiration
	response.DeviceCodeLifetime = validationResult.ValidatedRequest.Client.DeviceCodeLifetime

	// interval: same source as the polling throttle (client override when set,
	// otherwise the server default)
	if pollingInterval := validationResult.ValidatedRequest.Client.PollingInterval; pollingInterval != nil {
		response.Interval = *pollingInterval
	} else {
		response.Interval = g.options.DeviceFlow.Interval
	}

	// store device request (device code & user code)
	var err error
	response.DeviceCode, err = g.deviceFlowCodeService.StoreDeviceAuthorization(ctx, response.UserCode, &storage_models.DeviceCode{
		Description:     validationResult.ValidatedRequest.Client.Description,
		ClientId:        validationResult.ValidatedRequest.Client.ClientId,
		IsOpenId:        validationResult.ValidatedRequest.IsOpenIdRequest,
		Lifetime:        response.DeviceCodeLifetime,
		CreationTime:    g.clock.Now(),
		RequestedScopes: validationResult.ValidatedRequest.ValidatedResources.RawScopeValues(),
	})

	if err != nil {
		return nil, err
	}

	return response, nil
}
