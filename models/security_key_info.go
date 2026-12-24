// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package models

import (
	"github.com/gonewx/wicket/tokens"
)

type SecurityKeyInfo struct {
	// Key is the validation key, meant to be a public key. Of a private key
	// only the public part is published and used; a symmetric key is left out
	// of the key set document and cannot validate tokens.
	Key              tokens.SecurityKey
	SigningAlgorithm string
	// KeyId is the stable public JWKS key id. When set it is published verbatim
	// so a token header kid resolves through JWKS; when empty the RFC 7638
	// thumbprint of the key is published.
	KeyId string
}
