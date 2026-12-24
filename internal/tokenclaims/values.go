// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"

	"github.com/gonewx/wicket/claims"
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
	left, ok := jsonValue(a.Value)
	if !ok {
		return false
	}
	right, ok := jsonValue(b.Value)
	return ok && sameJSON(left, right)
}

// jsonValue returns value as JSON decodes it, with the digits of its numbers
// kept, and false when it cannot be written as JSON.
func jsonValue(value any) (any, bool) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var out any
	if err := decoder.Decode(&out); err != nil {
		return nil, false
	}
	return out, true
}

func sameJSON(a, b any) bool {
	switch a := a.(type) {
	case json.Number:
		b, ok := b.(json.Number)
		return ok && sameNumber(a.String(), b.String())
	case []any:
		b, ok := b.([]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for i := range a {
			if !sameJSON(a[i], b[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		b, ok := b.(map[string]any)
		if !ok || len(a) != len(b) {
			return false
		}
		for key, value := range a {
			other, ok := b[key]
			if !ok || !sameJSON(value, other) {
				return false
			}
		}
		return true
	}
	return a == b
}

// sameNumber compares two JSON numbers by their decimal digits. Converting
// them to float64 would make neighbouring large integers equal.
func sameNumber(a, b string) bool {
	if a == b {
		return true
	}
	left, ok := parseDecimal(a)
	if !ok {
		return false
	}
	right, ok := parseDecimal(b)
	return ok && left == right
}

// decimal is the number 0.digits * 10^exponent, with no zero at either end of
// digits. Zero is the zero value.
type decimal struct {
	negative bool
	digits   string
	exponent int64
}

// parseDecimal reads a JSON number, and reports false when its exponent is out
// of range.
func parseDecimal(number string) (decimal, bool) {
	unsigned, negative := strings.CutPrefix(number, "-")
	mantissa, power, exponential := strings.Cut(strings.ToLower(unsigned), "e")
	exponent := int64(0)
	if exponential {
		parsed, err := strconv.ParseInt(power, 10, 32)
		if err != nil {
			return decimal{}, false
		}
		exponent = parsed
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := whole + fraction
	significant := strings.TrimLeft(digits, "0")
	if significant == "" {
		return decimal{}, true
	}
	exponent += int64(len(whole) - (len(digits) - len(significant)))
	return decimal{negative: negative, digits: strings.TrimRight(significant, "0"), exponent: exponent}, true
}
