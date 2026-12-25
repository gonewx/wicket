// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package authtime reads the auth_time claim of a login ticket, in whatever type
// a host or a store put it there.
package authtime

import (
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
)

// tolerance is how far ahead of the clock an authentication time may be. A
// later one is no time in seconds, but for example one in milliseconds.
const tolerance = 24 * time.Hour

// Seconds returns value as seconds since the epoch. It reads integers,
// floating point numbers, json.Number and strings of digits, and reports false
// for everything that is not a positive number of seconds.
func Seconds(value any) (int64, bool) {
	var seconds int64
	switch reflected := reflect.ValueOf(value); reflected.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		seconds = reflected.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if reflected.Uint() <= math.MaxInt64 {
			seconds = int64(reflected.Uint())
		}
	case reflect.Float32, reflect.Float64:
		seconds = whole(reflected.Float())
	case reflect.String:
		parsed, err := strconv.ParseInt(reflected.String(), 10, 64)
		if err == nil {
			seconds = parsed
		} else if number, ok := value.(json.Number); ok {
			if float, err := number.Float64(); err == nil {
				seconds = whole(float)
			}
		}
	}
	if seconds <= 0 {
		return 0, false
	}
	return seconds, true
}

func whole(value float64) int64 {
	if value >= 1 && value < math.MaxInt64 {
		return int64(value)
	}
	return 0
}

// TooLate reports whether seconds lies so far ahead of now that it cannot be
// the time of an authentication.
func TooLate(seconds int64, now time.Time) bool {
	return seconds > now.Add(tolerance).Unix()
}

// Of returns when principal authenticated according to its first identity, and
// false when that is unknown.
func Of(principal *claims.ClaimsPrincipal, now time.Time) (int64, bool) {
	if principal == nil || len(principal.Identities) == 0 {
		return 0, false
	}
	claim := principal.Identities[0].FindFirst(wicket.JwtClaimTypesAuthenticationTime)
	if claim == nil {
		return 0, false
	}
	seconds, ok := Seconds(claim.Value)
	if !ok || TooLate(seconds, now) {
		return 0, false
	}
	return seconds, true
}
