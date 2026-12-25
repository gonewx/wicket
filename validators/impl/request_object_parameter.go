// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lestrrat-go/jwx/v3/jws"

	validators_models "github.com/gonewx/wicket/validators/models"
)

// requestObjectParameter writes a value of a request object as the request
// parameter it stands for. Numbers are written without an exponent.
func requestObjectParameter(value any) string {
	if parameter, ok := requestObjectParameterValue(value); ok {
		return parameter
	}
	return fmt.Sprint(value)
}

// unsetParameterFromOutside returns the name of a parameter that parameters
// hold, also with an empty value, while the request object of request gives it
// as null or as an empty array. Such a member sets no value, so that
// parameters can only have it from outside the request object. Of several
// names the first in alphabetical order is returned.
//
// The signature of the request object must have been verified. One that is not
// a JWS, which only a request object validator of the host accepts, is not
// looked into.
func unsetParameterFromOutside(request *validators_models.ValidatedAuthorizeRequest, parameters url.Values) (string, bool) {
	if request.RequestObject == "" {
		return "", false
	}
	object, err := jws.Parse([]byte(request.RequestObject))
	if err != nil {
		return "", false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(object.Payload(), &members); err != nil {
		return "", false
	}
	var unset []string
	for name, value := range members {
		if _, given := parameters[name]; given && setsNoValue(value) {
			unset = append(unset, name)
		}
	}
	if len(unset) == 0 {
		return "", false
	}
	return slices.Min(unset), true
}

// maxLoggedParameterNameBytes bounds a parameter name in the log.
const maxLoggedParameterNameBytes = 64

// loggableParameterName prepares the name of a parameter for the log. It comes
// from the request, so it is cut to a bounded length, and every character that
// is not printable, line breaks among them, becomes a question mark.
func loggableParameterName(name string) string {
	return strings.Map(func(c rune) rune {
		if c == utf8.RuneError || !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, name[:min(len(name), maxLoggedParameterNameBytes)])
}

// setsNoValue reports whether value is null or an empty array.
func setsNoValue(value json.RawMessage) bool {
	if bytes.Equal(value, []byte("null")) {
		return true
	}
	var list []json.RawMessage
	return json.Unmarshal(value, &list) == nil && len(list) == 0
}
