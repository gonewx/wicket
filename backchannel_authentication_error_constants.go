// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wicket

import "errors"

// Errors of the backchannel authentication endpoint (OpenID Connect CIBA Core
// 1.0, §13) that only concern the hint or the user code of a request. A
// validators.BackchannelAuthenticationUserValidator returns them, wrapped or
// not, to have the client told.
var (
	// BackchannelAuthenticationErrorsUnknownUserId reports that the hint does
	// not identify a user.
	BackchannelAuthenticationErrorsUnknownUserId = errors.New("unknown_user_id")
	// BackchannelAuthenticationErrorsExpiredLoginHintToken reports that the
	// login_hint_token has expired.
	BackchannelAuthenticationErrorsExpiredLoginHintToken = errors.New("expired_login_hint_token")
	// BackchannelAuthenticationErrorsMissingUserCode reports that the user has
	// a user code and the request carries none.
	BackchannelAuthenticationErrorsMissingUserCode = errors.New("missing_user_code")
	// BackchannelAuthenticationErrorsInvalidUserCode reports that the user code
	// of the request is not the one of the user.
	BackchannelAuthenticationErrorsInvalidUserCode = errors.New("invalid_user_code")
)
