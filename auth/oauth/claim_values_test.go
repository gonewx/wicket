// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oauth_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth/oauth"
	"github.com/gonewx/wicket/claims"
)

func claimValues(claimType, data string, names ...string) []any {
	var action oauth.ClaimAction = oauth.NewJsonKeyClaimAction(claimType, names[0])
	if len(names) > 1 {
		action = oauth.NewJsonSubKeyClaimAction(claimType, names[0], names[1])
	}
	identity := claims.NewClaimsIdentity()
	action.Run(data, identity, "issuer")
	var values []any
	for _, claim := range identity.Claims() {
		values = append(values, claim.Value)
	}
	return values
}

func TestClaimActionValues(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		names []string
		data  string
		want  []any
	}{
		"text":                       {[]string{"a"}, `{"a":"x"}`, []any{"x"}},
		"empty text":                 {[]string{"a"}, `{"a":""}`, []any{""}},
		"integer":                    {[]string{"a"}, `{"a":-7}`, []any{"-7"}},
		"large integer":              {[]string{"a"}, `{"a":9007199254740993}`, []any{"9007199254740993"}},
		"fraction":                   {[]string{"a"}, `{"a":1.50}`, []any{"1.50"}},
		"exponent":                   {[]string{"a"}, `{"a":1E400}`, []any{"1E400"}},
		"negative zero":              {[]string{"a"}, `{"a":-0}`, []any{"-0"}},
		"true":                       {[]string{"a"}, `{"a":true}`, []any{"true"}},
		"false":                      {[]string{"a"}, `{"a":false}`, []any{"false"}},
		"null":                       {[]string{"a"}, `{"a":null}`, nil},
		"object":                     {[]string{"a"}, `{"a":{"b":1}}`, nil},
		"list":                       {[]string{"a"}, `{"a":["x",42,true,null]}`, []any{"x", "42", "true"}},
		"objects and lists in lists": {[]string{"a"}, `{"a":[{"b":"x"},["y"]]}`, []any{map[string]any{"b": "x"}, []any{"y"}}},
		"empty list":                 {[]string{"a"}, `{"a":[]}`, nil},
		"member given twice":         {[]string{"a"}, `{"a":"first","a":"second"}`, []any{"first"}},
		"address as name":            {[]string{"https://example.com/role"}, `{"https://example.com/role":"admin"}`, []any{"admin"}},
		"dot in the name":            {[]string{"a.b"}, `{"a.b":"name"}`, []any{"name"}},
		"escaped dot in the name":    {[]string{`a\.b`}, `{"a.b":"name"}`, []any{"name"}},
		"name before path":           {[]string{"a.b"}, `{"a":{"b":"path"},"a.b":"name"}`, []any{"name"}},
		"null name before path":      {[]string{"a.b"}, `{"a":{"b":"path"},"a.b":null}`, nil},
		"path":                       {[]string{"a.b.c"}, `{"a":{"b":{"c":"x"}}}`, []any{"x"}},
		"path into a list":           {[]string{"a.#.b"}, `{"a":[{"b":"x"},{"b":2}]}`, []any{"x", "2"}},
		"path that counts":           {[]string{"a.#"}, `{"a":["x","y"]}`, []any{"2"}},
		"special characters":         {[]string{"a*|#@b"}, `{"a*|#@b":"x"}`, []any{"x"}},
		"second level number":        {[]string{"age", "min"}, `{"age":{"min":21}}`, []any{"21"}},
		"second level address":       {[]string{"https://example.com/user", "x.role"}, `{"https://example.com/user":{"x.role":"admin"}}`, []any{"admin"}},
		"second level path":          {[]string{"a", "b.c"}, `{"a":{"b":{"c":"x"}}}`, []any{"x"}},
		"address before a path":      {[]string{"https://example.com/a", "b.c"}, `{"https://example.com/a":{"b":{"c":"x"}}}`, nil},
		"not an object":              {[]string{"a"}, `["a"]`, nil},
		"no data":                    {[]string{"a"}, "", nil},
		"not JSON, text":             {[]string{"a"}, `{"a":"x"`, nil},
		"not JSON, word":             {[]string{"a"}, `{"a":tru}`, nil},
		"not JSON, number":           {[]string{"a"}, `{"a":-7abc}`, nil},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, test.want, claimValues("c", test.data, test.names...))
		})
	}
}

func TestUserIdentifierIsReadFromTextByDefault(t *testing.T) {
	t.Parallel()

	for _, claimType := range []string{claims.NameIdentifier, wicket.JwtClaimTypesSubject} {
		for data, want := range map[string][]any{
			`{"id":"42"}`:                 {"42"},
			`{"id":42}`:                   nil,
			`{"id":true}`:                 nil,
			`{"id":[42,false]}`:           nil,
			`{"id":[{"b":1},["x"],"42"]}`: {"42"},
		} {
			require.Equal(t, want, claimValues(claimType, data, "id"), data)
			require.Equal(t, want, claimValues(claimType, `{"user":`+data+`}`, "user", "id"), data)
		}
	}
}

// TestConversionOfTheHostMakesANumberAnIdentifier keeps what a host asks for
// when it writes a conversion into the path.
func TestConversionOfTheHostMakesANumberAnIdentifier(t *testing.T) {
	t.Parallel()

	for _, claimType := range []string{claims.NameIdentifier, wicket.JwtClaimTypesSubject} {
		require.Equal(t, []any{"9007199254740993"}, claimValues(claimType, `{"id":9007199254740993}`, "id.@tostr"))
		require.Equal(t, []any{"42"}, claimValues(claimType, `{"user":{"id":42}}`, "user", "id.@tostr"))
	}
}
