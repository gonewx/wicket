// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwt"
)

// ownTokenClockSkew is how far ahead of the local clock the iat and nbf of a
// token issued by this server may lie: the instances of a deployment do not
// share one clock (RFC 7519 sections 4.1.5 and 4.1.6).
const ownTokenClockSkew = 60 * time.Second

// ownTokenLifetime returns the options that tolerate ownTokenClockSkew in iat
// and nbf. The skew option alone would extend exp as well, so exp is checked
// once more without any tolerance.
func ownTokenLifetime() []jwt.ParseOption {
	return []jwt.ParseOption{
		jwt.WithAcceptableSkew(ownTokenClockSkew),
		jwt.WithValidator(jwt.ValidatorFunc(func(ctx context.Context, token jwt.Token) error {
			return jwt.IsExpirationValid().Validate(jwt.SetValidationCtxSkew(ctx, 0), token)
		})),
	}
}
