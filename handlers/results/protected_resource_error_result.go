// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package results

import (
	"net/http"

	"github.com/gonewx/wicket"
)

type ProtectedResourceErrorResult struct {
	Error            error
	ErrorDescription string
}

func NewProtectedResourceErrorResult(
	err error,
	errorDescription string,
) *ProtectedResourceErrorResult {
	return &ProtectedResourceErrorResult{
		Error:            err,
		ErrorDescription: errorDescription,
	}
}

func (prer *ProtectedResourceErrorResult) Execute(w http.ResponseWriter, r *http.Request) error {

	statusCode := http.StatusUnauthorized

	if code, ok := wicket.ProtectedResourceErrorStatusCodes[prer.Error]; ok {
		statusCode = code
	}

	errorCode := prer.Error
	errorDescription := prer.ErrorDescription
	if errorCode == wicket.ProtectedResourceErrorsExpiredToken {
		errorCode = wicket.ProtectedResourceErrorsInvalidToken
		errorDescription = "The access token expired"
	}

	// Only RFC 6750 codes go on the wire; anything else (including nil) is
	// reported as invalid_token.
	if _, ok := wicket.ProtectedResourceErrorStatusCodes[errorCode]; !ok {
		errorCode = wicket.ProtectedResourceErrorsInvalidToken
	}

	// RFC 6750 §3: a single Bearer challenge, parameters realm, error,
	// error_description. Headers must be set before WriteHeader to be sent.
	challenge := "Bearer realm=\"wicket\", error=" + quotedString(errorCode.Error())
	if errorDescription != "" {
		challenge += ", error_description=" + quotedString(errorDescription)
	}

	w.Header().Set("WWW-Authenticate", challenge)
	HttpRespSetNoCache(w)
	w.WriteHeader(statusCode)

	return nil
}
