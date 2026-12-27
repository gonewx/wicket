// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"errors"
	"fmt"

	"github.com/gonewx/wicket/storage"
)

// clientLoadFailure is the error of a token request whose client could not be
// loaded again while its tokens were issued. err is nil or the error of
// extensions.FindEnabledClientById, which repeats nothing a store wrote.
func clientLoadFailure(err error) error {
	if err == nil || errors.Is(err, storage.ErrNotFound) {
		return errors.New("Client does not exist anymore.")
	}
	return fmt.Errorf("load client while issuing tokens: %w", err)
}
