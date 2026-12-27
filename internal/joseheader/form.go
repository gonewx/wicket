// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package joseheader

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jws"
)

var (
	errNotCompact = errors.New("the token is not a JWS in the compact serialization")
	errHeader     = errors.New("the protected header of the token cannot be read")
	errCrit       = errors.New("the token has a crit header, and no extension is supported")
	errContent    = errors.New("the content of the token is not exactly one JSON object; a token inside a token is not supported")
)

// CheckForm refuses a token that has a crit header, or whose content is not
// exactly one JSON object. A token inside a token is refused as well: its
// reader would check the header of the outer one and use the claims of the
// inner one.
//
// White space around the token is ignored, as the JWT parser does. Whatever
// cannot be read then is refused, so that a token the parser accepts is never
// let through unchecked. The signature is not verified, and the errors never
// quote the token.
func CheckForm(token string) error {
	token = strings.TrimSpace(token)
	message, err := jws.Parse([]byte(token), jws.WithCompact())
	if err != nil {
		return errNotCompact
	}
	critical, err := HasCrit(token)
	if err != nil {
		return errHeader
	}
	if critical {
		return errCrit
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(message.Payload(), &members); err != nil || members == nil {
		return errContent
	}
	return nil
}
