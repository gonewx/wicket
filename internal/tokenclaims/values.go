// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"reflect"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/exactjson"
)

// Copies returns a copy of every claim of list. Maps and slices in a value are
// copied at every depth, so changing them does not reach list; a value of any
// other kind, such as a pointer, is shared.
func Copies(list []*claims.Claim) []*claims.Claim {
	out := make([]*claims.Claim, 0, len(list))
	for _, claim := range list {
		if claim == nil {
			continue
		}
		copied := *claim
		if copied.Value != nil {
			copied.Value = copyValue(reflect.ValueOf(copied.Value)).Interface()
		}
		out = append(out, &copied)
	}
	return out
}

func copyValue(value reflect.Value) reflect.Value {
	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return value
		}
		return copyValue(value.Elem())
	case reflect.Map:
		if value.IsNil() {
			return value
		}
		out := reflect.MakeMapWithSize(value.Type(), value.Len())
		for entries := value.MapRange(); entries.Next(); {
			out.SetMapIndex(entries.Key(), copyValue(entries.Value()))
		}
		return out
	case reflect.Slice:
		if value.IsNil() {
			return value
		}
		out := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for i := range value.Len() {
			out.Index(i).Set(copyValue(value.Index(i)))
		}
		return out
	}
	return value
}

// sameClaim reports whether a and b are the same claim once written as JSON. A
// store may keep the saved claims as JSON and hand a number back as float64
// and a []string as []any, while the claims service returns the original types.
func sameClaim(a, b *claims.Claim) bool {
	if a == nil || b == nil || a.Type != b.Type || a.Issuer != b.Issuer {
		return false
	}
	if claims.NewClaimComparer().Equal(a, b) {
		return true
	}
	return exactjson.Same(a.Value, b.Value)
}
