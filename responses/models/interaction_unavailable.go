// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import "errors"

// ErrInteractionUnavailable is the Error of an InteractionResponse when the
// server cannot send the user to a page it needs, because it cannot sign the
// receipt the request returns with. The authorize endpoint answers it with
// status 500 and consumes no pushed authorization request, so the same address
// works again once the failure is over.
var ErrInteractionUnavailable = errors.New("the login interaction is unavailable")
