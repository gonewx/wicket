// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package validators

import (
	"errors"
	"fmt"

	"github.com/gonewx/wicket"
)

// ErrRequestObjectReplayUnavailable reports that the jti of a signed request
// object could not be registered because the replay registry failed. Nothing
// may be concluded from it about the request: it is neither a replay nor a
// first use. An endpoint answers it with a fixed server error that carries no
// detail of the failure.
var ErrRequestObjectReplayUnavailable = errors.New("validators: request object replay registry unavailable")

// ErrUnavailable is for a validator of the host that cannot decide, such as
// one whose database is down. A validator that reports it, or an error that
// wraps it, has not refused anything: the endpoint answers with a fixed server
// error, and the type of the error is logged. It is not for an error that the
// content of the request brings about, or anyone could cause server errors. It
// wraps wicket.AuthorizeErrorsServerError, which every validator may use as well.
var ErrUnavailable = fmt.Errorf("validators: a validator of the host is unavailable: %w", wicket.AuthorizeErrorsServerError)
