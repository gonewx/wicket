// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
)

func newTestBasicAuthenticationSecretParser() *BasicAuthenticationSecretParser {
	return NewBasicAuthenticationSecretParser(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		config_options.NewWicketOptions(),
	)
}

func basicParserRequest(authorization string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/connect/token", nil)
	req.Header.Set("Authorization", authorization)
	return req
}

// RFC 9110 §11.1: the authentication scheme name is case-insensitive.
func TestBasicAuthenticationSecretParserSchemeIsCaseInsensitive(t *testing.T) {
	t.Parallel()

	credential := base64.StdEncoding.EncodeToString([]byte("client1:secret"))
	for _, scheme := range []string{"Basic", "basic", "BASIC"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()

			parsed, err := newTestBasicAuthenticationSecretParser().Parse(basicParserRequest(scheme + " " + credential))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if parsed == nil {
				t.Fatal("parsed secret = nil, want client1")
			}
			if parsed.Id != "client1" || parsed.Credential != "secret" || parsed.Type != wicket.ParsedSecretTypesSharedSecret {
				t.Fatalf("parsed = %+v, want client1/secret shared secret", parsed)
			}
		})
	}
}

// A header that is not Basic, including one too short to hold the scheme,
// carries no Basic credentials and is ignored without panicking.
func TestBasicAuthenticationSecretParserIgnoresOtherHeaders(t *testing.T) {
	t.Parallel()

	for _, authorization := range []string{"Basi", "basic", "Bearer x", "Basicx Y2xpZW50MTpzZWNyZXQ="} {
		t.Run(authorization, func(t *testing.T) {
			t.Parallel()

			parsed, err := newTestBasicAuthenticationSecretParser().Parse(basicParserRequest(authorization))
			if err != nil || parsed != nil {
				t.Fatalf("parse = %+v, %v; want nil, nil", parsed, err)
			}
		})
	}
}
