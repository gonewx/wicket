// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"log/slog"

	"github.com/gonewx/wicket"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// backchannelRequestUserIsActive reports whether the user who approved request
// may still obtain tokens. It asks about the principal the tokens are issued
// for. A request that names no user is refused without asking: nobody could be
// checked, and its tokens could not be revoked by user either.
func (s *TokenRequestValidator) backchannelRequestUserIsActive(request *storage_models.BackchannelAuthenticationRequest) bool {
	subjectId := request.GrantSubjectId()
	if subjectId == "" {
		s.Logger.Error("Backchannel authentication request names no user", slog.String("clientId", s.validatedRequest.Client.ClientId))
		return false
	}

	isActiveCtx := models_contexts.NewIsActiveContext(request.Subject, s.validatedRequest.Client, wicket.ProfileIsActiveCallersBackchannelAuthenticationValidation)
	s.Profile.IsActive(isActiveCtx)
	if !isActiveCtx.IsActive {
		s.Logger.Error("User has been disabled", slog.String("subjectId", subjectId))
	}
	return isActiveCtx.IsActive
}
