// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package models

// TokenRevocationResponse Models a token revocation response
type TokenRevocationResponse struct {
	// Success reports whether the token was found in a token store. It is also
	// true when the token was found but belongs to another client and was
	// therefore not revoked; it does not by itself mean the token was removed.
	Success bool

	// TokenType is the type of the token looked up: the token type hint, or
	// the type of the store the token was found in. It is set whether or not
	// the token was found or revoked.
	TokenType string

	// Gets or sets an error (if present).
	Error error
}
