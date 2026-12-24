// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
)

func basicCredential(pair string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(pair))
}

// RFC 6749 section 2.3.1: the client id and the secret are form-urlencoded
// before they are joined; the length limits apply to the decoded values.
func TestBasicAuthenticationSecretParserDecodesFormEncoding(t *testing.T) {
	t.Parallel()

	limits := config_options.NewWicketOptions().InputLengthRestrictions
	for name, tc := range map[string]struct{ id, secret string }{
		"reserved characters":      {id: "https://client.example/a b", secret: "a+b/c=d:e%f&g"},
		"html entity is no entity": {id: "client", secret: "a&amp;b"},
		"secret of maximum length": {id: "client", secret: strings.Repeat("+", limits.ClientSecret)},
		"non ascii":                {id: "client", secret: "密钥"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			parsed, err := newTestBasicAuthenticationSecretParser().Parse(basicParserRequest(
				basicCredential(url.QueryEscape(tc.id) + ":" + url.QueryEscape(tc.secret))))
			if err != nil || parsed == nil {
				t.Fatalf("Parse = %+v, %v; want a credential", parsed, err)
			}
			if parsed.Id != tc.id || parsed.Credential != tc.secret {
				t.Fatalf("parsed = %q / %q, want %q / %q", parsed.Id, parsed.Credential, tc.id, tc.secret)
			}
		})
	}
}

func TestBasicAuthenticationSecretParserRefusesMalformedEncoding(t *testing.T) {
	t.Parallel()

	limits := config_options.NewWicketOptions().InputLengthRestrictions
	for name, pair := range map[string]string{
		"broken client id": "cli%zz:secret",
		"broken secret":    "client:100%",
		"secret too long":  "client:" + strings.Repeat("%2B", limits.ClientSecret+1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			parsed, err := newTestBasicAuthenticationSecretParser().Parse(basicParserRequest(basicCredential(pair)))
			if err != nil || parsed != nil {
				t.Fatalf("Parse = %+v, %v; want nil, nil", parsed, err)
			}
		})
	}
}
