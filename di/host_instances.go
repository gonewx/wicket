// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"io"
	"log/slog"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
)

// The container closes, at the end of a request, whatever a request scope
// resolved that has a Close or CloseAsync method. The instances below are
// shared by requests and belong to the host, so an instance with such a method
// is handed to the container behind a type with the methods of the port only.
// One without is handed over as it is, except a password validator. Authentication handlers are not among
// them: a handler is made for one request and is closed with it.

type hostProfileService struct{ services.ProfileService }

// hostResourceOwnerPasswordValidator also checks the answer of the validator, so
// every validator of the host is handed over behind it.
type hostResourceOwnerPasswordValidator struct {
	host   validators.ResourceOwnerPasswordValidator
	logger *slog.Logger
}

// Validate makes sure that a refusal of the host names an error of the
// protocol, and that it leaves a result that can be used.
func (v hostResourceOwnerPasswordValidator) Validate(validation *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	err := v.host.Validate(validation)
	validation.Result = checkedGrant(validation.Result, err, "resource owner password validator", v.logger)
	return nil
}

type hostBackchannelAuthenticationUserValidator struct {
	validators.BackchannelAuthenticationUserValidator
}

type hostAuthorizationParametersMessageStore struct {
	storage.AuthorizationParametersMessageStore
}

// closable reports whether a request scope would close the instance.
func closable(instance any) bool {
	switch instance.(type) {
	case io.Closer, godi.AsyncDisposable:
		return true
	}
	return false
}
