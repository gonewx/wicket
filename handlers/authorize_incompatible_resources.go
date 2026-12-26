// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/handlers/results"
	"github.com/gonewx/wicket/internal/signing"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// refuseIncompatibleResources answers a request no access token can come of:
// the API resources left after login and consent accept no common signing
// algorithm. A request that names resources is left alone, as each of its
// token requests may name one of them. The result is nil when the request may
// proceed. It must run after the interaction: a user who has not signed in is
// not to be sent to the client (RFC 9700 section 4.11.2), and one who consents
// may leave resources out.
func (h *authorizeBaseHandler) refuseIncompatibleResources(request *validators_models.ValidatedAuthorizeRequest) endpointResult {
	if request == nil || request.Client == nil || request.ValidatedResources == nil || request.ValidatedResources.Resources == nil ||
		!request.AccessTokenRequested() || len(request.RequestedResourceIndiators) > 0 ||
		request.Client.AccessTokenType == wicket.AccessTokenTypeReference {
		return nil
	}
	resources := request.ValidatedResources.FilterByResourceGap("").Resources.ApiResources()
	if _, err := signing.AccessTokenAlgorithms(h.logger, request.ClientId, resources); err == nil {
		return nil
	}
	return results.NewAuthorizeClientErrorResult(h.errorResult(request, wicket.AuthorizeErrorsInvalidTarget, "").Response)
}
