// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package exactjson decodes and compares JSON values without rounding their
// integers. encoding/json decodes a number into an any as float64, which turns
// an integer beyond 2^53 into another one.
package exactjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// maxExactFloat is 2^53. A float64 holds every integer up to it.
const maxExactFloat = 1 << 53

// Decode decodes the single JSON value in data. It returns what encoding/json
// returns for an any, except for integers beyond 2^53: see Number.
func Decode(data []byte) (any, error) {
	value, err := decodeNumbers(data)
	if err != nil {
		return nil, err
	}
	return convert(value)
}

// Number returns the value of a JSON number: a float64 for one written with a
// fraction or an exponent and for an integer up to 2^53; for a larger integer
// an int64, a uint64 when only that holds it, and otherwise number itself.
func Number(number json.Number) (any, error) {
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		return number.Float64()
	}
	if integer, err := strconv.ParseInt(text, 10, 64); err == nil {
		if -maxExactFloat <= integer && integer <= maxExactFloat {
			return number.Float64()
		}
		return integer, nil
	}
	if integer, err := strconv.ParseUint(text, 10, 64); err == nil {
		return integer, nil
	}
	return number, nil
}

// MayBeRounded reports whether value is large enough to stand for an integer a
// float64 cannot hold.
func MayBeRounded(value float64) bool {
	return value >= maxExactFloat || value <= -maxExactFloat
}

// decodeNumbers decodes data with every number kept as json.Number.
func decodeNumbers(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("exactjson: data after the JSON value")
	}
	return value, nil
}

func convert(value any) (any, error) {
	var err error
	switch value := value.(type) {
	case json.Number:
		return Number(value)
	case []any:
		for i := range value {
			if value[i], err = convert(value[i]); err != nil {
				return nil, err
			}
		}
	case map[string]any:
		for key, member := range value {
			if value[key], err = convert(member); err != nil {
				return nil, err
			}
		}
	}
	return value, nil
}
