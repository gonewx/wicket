// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package joseheader_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/internal/joseheader"
)

func compact(header, content string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(header)) + "." + encode([]byte(content)) + "." + encode([]byte("signature"))
}

func TestCheckForm(t *testing.T) {
	t.Parallel()

	const (
		plain   = `{"alg":"RS256"}`
		content = `{"sub":"private-7f3a"}`

		notCompact = "not a JWS in the compact serialization"
		crit       = "crit header"
		object     = "not exactly one JSON object"
	)
	for name, tc := range map[string]struct{ token, want string }{
		"one object":                        {compact(plain, content), ""},
		"an empty object":                   {compact(plain, "{}"), ""},
		"white space around the object":     {compact(plain, " \t\r\n"+content+"\n "), ""},
		"members named like crit":           {compact(`{"alg":"RS256","Crit":["x"],"CRIT":["x"]}`, content), ""},
		"crit in the content":               {compact(plain, `{"crit":["x"]}`), ""},
		"an unknown extension":              {compact(`{"alg":"RS256","crit":["x"],"x":1}`, content), crit},
		"an unknown extension that is gone": {compact(`{"alg":"RS256","crit":["x"]}`, content), crit},
		"crit null":                         {compact(`{"alg":"RS256","crit":null}`, content), crit},
		"crit empty":                        {compact(`{"alg":"RS256","crit":[]}`, content), crit},
		"crit null, then a list":            {compact(`{"alg":"RS256","crit":null,"crit":["x"]}`, content), crit},
		"crit a list, then null":            {compact(`{"alg":"RS256","crit":["x"],"crit":null}`, content), crit},
		"crit b64":                          {compact(`{"alg":"RS256","crit":["b64"],"b64":true}`, content), crit},
		"crit escaped":                      {compact(`{"alg":"RS256","cr\u0069t":["x"]}`, content), crit},
		"crit and a token inside":           {compact(`{"alg":"RS256","crit":["x"]}`, compact(plain, content)), crit},
		"a token inside":                    {compact(plain, compact(plain, content)), object},
		"a token inside, declared":          {compact(`{"alg":"RS256","cty":"JWT"}`, compact(plain, content)), object},
		"two objects":                       {compact(plain, content+content), object},
		"text after the object":             {compact(plain, content+"x"), object},
		"text before the object":            {compact(plain, "x"+content), object},
		"a byte order mark":                 {compact(plain, "\ufeff"+content), object},
		"a list":                            {compact(plain, "["+content+"]"), object},
		"a string":                          {compact(plain, `"private-7f3a"`), object},
		"null":                              {compact(plain, "null"), object},
		"no content":                        {compact(plain, ""), object},
		"nothing":                           {"", notCompact},
		"no token":                          {"private-7f3a", notCompact},
		"two segments":                      {strings.Join(strings.Split(compact(plain, content), ".")[:2], "."), notCompact},
		"four segments":                     {compact(plain, content) + ".e30", notCompact},
		"the JSON serialization":            {`{"payload":"e30","protected":"e30","signature":"c2ln"}`, notCompact},
		"a header that is a list":           {compact("[]", content), notCompact},
		"a space within":                    {strings.Replace(compact(plain, content), "J", "J ", 1), notCompact},
		// The parser ignores a line break within a segment, and so does the
		// check of the header.
		"a line break within":          {strings.Replace(compact(plain, content), "J", "J\n", 1), ""},
		"crit and a line break within": {strings.Replace(compact(`{"alg":"RS256","crit":["x"]}`, content), "J", "J\n", 1), crit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := joseheader.CheckForm(tc.token)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "private-7f3a")
		})
	}
}

// The parser of JWTs trims the token, so white space around it must not keep
// the check from seeing what the parser sees.
func TestCheckFormIgnoresWhiteSpaceAroundTheToken(t *testing.T) {
	t.Parallel()

	for _, space := range []string{" ", "\t", "\n", "\r", "\r\n", "\v", "\f", "\u0085", "\u00a0", "\u2003", "\u2028", "\u3000"} {
		for _, place := range []func(string) string{
			func(token string) string { return space + token },
			func(token string) string { return token + space },
		} {
			require.NoError(t, joseheader.CheckForm(place(compact(`{"alg":"RS256"}`, "{}"))), "%q", space)
			require.ErrorContains(t, joseheader.CheckForm(place(compact(`{"alg":"RS256","crit":["x"]}`, "{}"))), "crit header", "%q", space)
		}
	}
	for _, other := range []string{"\u200b", "\ufeff", "\x00", "\xa0"} {
		require.Error(t, joseheader.CheckForm(other+compact(`{"alg":"RS256"}`, "{}")), "%q", other)
	}
}
