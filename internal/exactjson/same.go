// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package exactjson

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Same reports whether a and b are the same value once written as JSON. Numbers
// are compared by their decimal digits, whatever Go types hold them. A value
// that cannot be written as JSON is the same as nothing.
func Same(a, b any) bool {
	left, ok := written(a)
	if !ok {
		return false
	}
	right, ok := written(b)
	return ok && sameJSON(left, right)
}

// written returns value as JSON decodes it, with the digits of its numbers
// kept, and false when it cannot be written as JSON.
func written(value any) (any, bool) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, false
	}
	out, err := decodeNumbers(raw)
	return out, err == nil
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
