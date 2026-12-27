// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package joseheader_test

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/internal/joseheader"
)

func TestHasCrit(t *testing.T) {
	t.Parallel()

	for header, want := range map[string]bool{
		`{"alg":"RS256"}`:                   false,
		`{"alg":"RS256","example":1}`:       false,
		`{"CRIT":["example"],"Crit":["x"]}`: false,
		`{"nested":{"crit":["example"]}}`:   false,
		`{"crit":["example"],"example":1}`:  true,
		`{"crit":[]}`:                       true,
		`{"crit":null}`:                     true,
		`{"crit":"example"}`:                true,
		`{"crit":["b64"],"b64":true}`:       true,
		`{"crit":["example"],"crit":null}`:  true,
		`{"cr\u0069t":["example"]}`:         true,
	} {
		got, err := joseheader.HasCrit(base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.c2ln")
		require.NoError(t, err, header)
		require.Equal(t, want, got, header)
	}
	for _, header := range []string{"", "null", "[]", "1", "{}{}"} {
		_, err := joseheader.HasCrit(base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.")
		require.Error(t, err, header)
	}
	for _, token := range []string{"", "%.e30.", "e30=.e30."} {
		_, err := joseheader.HasCrit(token)
		require.Error(t, err, token)
	}
}
