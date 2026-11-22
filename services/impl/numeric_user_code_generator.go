// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"crypto/rand"
	"math/big"
	"strconv"

	"github.com/gonewx/wicket"
)

// NumericUserCodeGenerator Implements device flow user code generation
type NumericUserCodeGenerator struct {
	UserCodeType string
	RetryLimit   int
}

func NewNumericUserCodeGenerator() *NumericUserCodeGenerator {
	return &NumericUserCodeGenerator{
		UserCodeType: wicket.UserCodeTypesNumeric,
		RetryLimit:   5,
	}
}

// userCodeRange is the size of the 9-digit numeric user code space
// [100000000, 999999999].
var userCodeRange = big.NewInt(900000000)

// Generates the user code from crypto/rand as a 9-digit number in
// [100000000, 999999999].
func (g *NumericUserCodeGenerator) Generate() string {
	n, err := rand.Int(rand.Reader, userCodeRange)
	if err != nil {
		// crypto/rand reads do not fail on supported platforms; a failure here
		// means the system entropy source is broken.
		panic("wicket: crypto/rand failed while generating device flow user code: " + err.Error())
	}
	return strconv.FormatInt(n.Int64()+100000000, 10)
}

func (g *NumericUserCodeGenerator) GetUserCodeType() string {
	return g.UserCodeType
}

func (g *NumericUserCodeGenerator) GetRetryLimit() int {
	return g.RetryLimit
}
