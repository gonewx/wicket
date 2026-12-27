// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oauth

import (
	"strings"

	"github.com/tidwall/gjson"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
)

// claimValue returns what userData holds under the names, one level each, as a
// claim of claimType carries it: a string for text, for a number, which keeps
// the digits it was written with, and for true and false. A list yields a []any
// of its values without the nulls; objects and lists in it stay as they are. A
// single object, null, a missing value and data that is not JSON yield nil.
//
// Members of exactly these names come first, also when their value is null.
// When there are none, the names are read as one path in the syntax of gjson.
//
// By default a claim that identifies the user takes text only, also from a
// list: a number or a boolean there is more likely a wrong field, and all users
// would share the value "true". The result of a path counts, so a host that
// writes a conversion into it, such as id.@tostr, chooses to turn a number into
// an identifier. A boolean or a literal must not be used that way: it gives many
// users the same identifier.
func claimValue(claimType string, userData string, names ...string) any {
	if !gjson.Valid(userData) {
		return nil
	}
	value := gjson.Parse(userData)
	for _, name := range names {
		value = member(value, name)
	}
	if !value.Exists() {
		value = gjson.Get(userData, strings.Join(names, "."))
	}
	identifier := claimType == claims.NameIdentifier || claimType == wicket.JwtClaimTypesSubject
	scalar := scalarText
	if identifier {
		scalar = onlyText
	}
	if !value.IsArray() {
		return scalar(value)
	}
	values := []any{}
	for _, element := range value.Array() {
		if element.IsObject() || element.IsArray() {
			if !identifier {
				values = append(values, element.Value())
			}
		} else if text := scalar(element); text != nil {
			values = append(values, text)
		}
	}
	return values
}

// member returns the member of object with exactly this name.
func member(object gjson.Result, name string) gjson.Result {
	var found gjson.Result
	if object.IsObject() {
		object.ForEach(func(key, value gjson.Result) bool {
			if key.String() != name {
				return true
			}
			found = value
			return false
		})
	}
	return found
}

// onlyText returns the string for a text, else nil.
func onlyText(value gjson.Result) any {
	if value.Type != gjson.String {
		return nil
	}
	return value.Str
}

// scalarText returns the string for a text, a number or a boolean, else nil.
func scalarText(value gjson.Result) any {
	switch value.Type {
	case gjson.String:
		return value.Str
	case gjson.Number, gjson.True, gjson.False:
		return value.Raw
	}
	return nil
}
