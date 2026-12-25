// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestRequestObjectParameter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{"text", "text"},
		{"", ""},
		{float64(1000000), "1000000"},
		{float64(31536000), "31536000"},
		{float64(1.5), "1.5"},
		{float64(-1), "-1"},
		{float64(9223372036854774784), "9223372036854775000"},
		{json.Number("3000.0"), "3000"},
		{true, "true"},
		// Values without a form of their own are written as before.
		{map[string]any{"a": "b"}, "map[a:b]"},
		{nil, "<nil>"},
	} {
		require.Equal(t, tc.want, requestObjectParameter(tc.value), "%#v", tc.value)
	}
}

func TestUnsetRequestObjectParameter(t *testing.T) {
	t.Parallel()
	object := func(payload string) string {
		signed, err := jws.Sign([]byte(payload), jws.WithKey(jwa.HS256(), []byte("0123456789abcdef0123456789abcdef")))
		require.NoError(t, err)
		return string(signed)
	}
	for name, tc := range map[string]struct {
		object string
		outer  url.Values
		want   string
	}{
		"null":                      {object(`{"prompt":null}`), url.Values{"prompt": {"login"}}, "prompt"},
		"null, empty outer value":   {object(`{"prompt":null}`), url.Values{"prompt": {""}}, "prompt"},
		"empty array":               {object(`{"prompt":[ ]}`), url.Values{"prompt": {"login"}}, "prompt"},
		"two parameters":            {object(`{"prompt":null,"max_age":[]}`), url.Values{"prompt": {"login"}, "max_age": {"0"}}, "max_age"},
		"null, no outer value":      {object(`{"prompt":null}`), url.Values{"scope": {"openid"}}, ""},
		"empty string":              {object(`{"prompt":""}`), url.Values{"prompt": {""}}, ""},
		"array with a value":        {object(`{"resource":["urn:a"]}`), url.Values{"resource": {"urn:a"}}, ""},
		"array with an empty value": {object(`{"resource":[""]}`), url.Values{"resource": {""}}, ""},
		"zero":                      {object(`{"max_age":0}`), url.Values{"max_age": {"0"}}, ""},
		"other case":                {object(`{"Prompt":null}`), url.Values{"prompt": {"login"}}, ""},
		"no request object":         {"", url.Values{"prompt": {"login"}}, ""},
	} {
		request := validators_models.NewValidatedAuthorizeRequest()
		request.RequestObject = tc.object
		parameter, found := unsetParameterFromOutside(request, tc.outer)
		require.Equal(t, tc.want, parameter, name)
		require.Equal(t, tc.want != "", found, name)
	}
}

func TestLoggableParameterName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"":                      "",
		"max_age":               "max_age",
		"größe":                 "größe",
		"a\nb\rc\td\x00e\x7ff":  "a?b?c?d?e?f",
		"a\xffb":                "a?b",
		strings.Repeat("a", 64): strings.Repeat("a", 64),
		strings.Repeat("a", 65): strings.Repeat("a", 64),
		// A character is cut in the middle.
		strings.Repeat("a", 63) + "ö": strings.Repeat("a", 63) + "?",
	} {
		require.Equal(t, want, loggableParameterName(name), "%q", name)
	}
}
