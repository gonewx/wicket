// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package validators

import "errors"

// ErrRequestObjectReplayUnavailable reports that the jti of a signed request
// object could not be registered because the replay registry failed. Nothing
// may be concluded from it about the request: it is neither a replay nor a
// first use. An endpoint answers it with a fixed server error that carries no
// detail of the failure.
var ErrRequestObjectReplayUnavailable = errors.New("validators: request object replay registry unavailable")
