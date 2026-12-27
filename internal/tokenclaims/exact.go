// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/exactjson"
)

// RestoreIntegers returns list with the integers beyond 2^53 that decoding the
// payload of token has rounded. The payload is decoded again only when list
// holds a float64 that large. A number is replaced only by the one written at
// its place in the payload, and only when that one rounds to it; whatever does
// not match stays as it is. Neither list nor its claims are changed.
//
// token is not verified: list has to come from a token that was.
func RestoreIntegers(list []*claims.Claim, token string) []*claims.Claim {
	if !holdsRounded(list) {
		return list
	}
	payload := payloadNumbers(token)
	if payload == nil {
		return list
	}
	out := make([]*claims.Claim, len(list))
	for i, claim := range list {
		out[i] = claim
		if claim == nil || !mayBeRounded(claim.Value) {
			continue
		}
		if written, ok := payload[claim.Type]; ok {
			restored := *claim
			restored.Value = restore(claim.Value, written)
			out[i] = &restored
		}
	}
	return out
}

func holdsRounded(list []*claims.Claim) bool {
	for _, claim := range list {
		if claim != nil && mayBeRounded(claim.Value) {
			return true
		}
	}
	return false
}

// mayBeRounded reports whether value is or holds a float64 that may stand for
// an integer it cannot hold.
func mayBeRounded(value any) bool {
	switch value := value.(type) {
	case float64:
		return exactjson.MayBeRounded(value)
	case []any:
		for _, element := range value {
			if mayBeRounded(element) {
				return true
			}
		}
	case map[string]any:
		for _, member := range value {
			if mayBeRounded(member) {
				return true
			}
		}
	}
	return false
}

// payloadNumbers decodes the payload of a compact JWT with its numbers as they
// are written, or returns nil.
func payloadNumbers(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var payload map[string]any
	if decoder.Decode(&payload) != nil {
		return nil
	}
	return payload
}

// restore returns value with its rounded integers taken from written, the same
// value as the payload writes it.
func restore(value, written any) any {
	switch value := value.(type) {
	case float64:
		number, ok := written.(json.Number)
		if !ok || !exactjson.MayBeRounded(value) {
			return value
		}
		if rounded, err := number.Float64(); err != nil || rounded != value {
			return value
		}
		if exact, err := exactjson.Number(number); err == nil {
			return exact
		}
	case []any:
		elements, ok := written.([]any)
		if !ok || len(elements) != len(value) {
			return value
		}
		out := make([]any, len(value))
		for i := range value {
			out[i] = restore(value[i], elements[i])
		}
		return out
	case map[string]any:
		members, ok := written.(map[string]any)
		if !ok {
			return value
		}
		out := make(map[string]any, len(value))
		for key, member := range value {
			if other, ok := members[key]; ok {
				member = restore(member, other)
			}
			out[key] = member
		}
		return out
	}
	return value
}
