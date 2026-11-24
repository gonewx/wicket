// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"

	test_common "github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func bearerSchemeValidate(t *testing.T, authorization string) *validators_models.BearerTokenUsageValidationResult {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", authorization)

	result, err := NewBearerTokenUsageValidator(test_common.NewTestLogger()).Validate(req)
	require.NoError(t, err)
	require.NotNil(t, result)
	return result
}

// RFC 9110 §11.1: the scheme name is case-insensitive; §11.4: one or more
// spaces (1*SP) separate it from the token.
func TestBearerTokenUsageValidatorSchemeFindsToken(t *testing.T) {
	t.Parallel()

	for _, authorization := range []string{"Bearer tok", "bearer tok", "BEARER tok", "Bearer   tok"} {
		t.Run(authorization, func(t *testing.T) {
			t.Parallel()

			result := bearerSchemeValidate(t, authorization)
			require.True(t, result.TokenFound)
			require.Equal(t, "tok", result.Token)
			require.Equal(t, validators_models.AuthorizationHeader, result.UsageType)
		})
	}
}

// A scheme not followed by a space (another scheme name such as BearerX, or
// a tab separator) and a scheme without a token carry no bearer token.
func TestBearerTokenUsageValidatorSchemeFindsNoToken(t *testing.T) {
	t.Parallel()

	for _, authorization := range []string{"BearerX", "Bearertok", "Bearer\ttok", "Bearer", "bearer   "} {
		t.Run(authorization, func(t *testing.T) {
			t.Parallel()

			result := bearerSchemeValidate(t, authorization)
			require.False(t, result.TokenFound)
			require.Empty(t, result.Token)
		})
	}
}

type bearerSchemeLogRecord struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

// bearerSchemeCaptureHandler records every message with its attributes and
// also renders it through a TextHandler, so assertions can cover both forms.
type bearerSchemeCaptureHandler struct {
	mu      *sync.Mutex
	records *[]bearerSchemeLogRecord
	text    slog.Handler
	buf     *bytes.Buffer
	attrs   []slog.Attr
}

func newBearerSchemeCaptureHandler() *bearerSchemeCaptureHandler {
	buf := &bytes.Buffer{}
	return &bearerSchemeCaptureHandler{
		mu:      &sync.Mutex{},
		records: &[]bearerSchemeLogRecord{},
		text:    slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		buf:     buf,
	}
}

func (h *bearerSchemeCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *bearerSchemeCaptureHandler) Handle(ctx context.Context, r slog.Record) error {
	attrs := map[string]string{}
	for _, a := range h.attrs {
		attrs[a.Key] = a.Value.String()
	}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})

	h.mu.Lock()
	defer h.mu.Unlock()
	*h.records = append(*h.records, bearerSchemeLogRecord{level: r.Level, message: r.Message, attrs: attrs})
	return h.text.WithAttrs(h.attrs).Handle(ctx, r)
}

func (h *bearerSchemeCaptureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &clone
}

func (h *bearerSchemeCaptureHandler) WithGroup(string) slog.Handler { return h }

func (h *bearerSchemeCaptureHandler) snapshot() ([]bearerSchemeLogRecord, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]bearerSchemeLogRecord{}, *h.records...), h.buf.String()
}

// DW-458: an unrecognised Authorization header is logged by its length only;
// neither the header value nor its scheme name reaches the log.
func TestBearerTokenUsageValidatorSchemeUnexpectedHeaderLogsNoCredential(t *testing.T) {
	t.Parallel()

	const token = "s3cretTokenValue9f2a7c"

	cases := []struct {
		name          string
		authorization string
		forbidden     []string
		tokenFound    bool
	}{
		{name: "tab separator", authorization: "Bearer\t" + token, forbidden: []string{token}},
		{name: "no separator", authorization: "BearerX" + token, forbidden: []string{token}},
		{name: "scheme holds token", authorization: "Bearer\t" + token + " x", forbidden: []string{token}},
		{name: "other scheme", authorization: "Negotiate " + token, forbidden: []string{token, "Negotiate"}},
		{name: "lowercase bearer", authorization: "bearer " + token, forbidden: []string{token}, tokenFound: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newBearerSchemeCaptureHandler()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", tc.authorization)

			result, err := NewBearerTokenUsageValidator(slog.New(h)).Validate(req)
			require.NoError(t, err)
			require.NotNil(t, result)

			records, text := h.snapshot()

			var unexpected []bearerSchemeLogRecord
			for _, r := range records {
				if r.message == "Unexpected header format" {
					unexpected = append(unexpected, r)
				}
			}

			if tc.tokenFound {
				require.True(t, result.TokenFound)
				require.Equal(t, token, result.Token)
				require.Empty(t, unexpected, "a recognised header must not log Unexpected header format")
			} else {
				require.False(t, result.TokenFound)
				require.Empty(t, result.Token)

				require.Len(t, unexpected, 1, "the Unexpected header format record must be emitted")
				require.Equal(t, slog.LevelDebug, unexpected[0].level)
				require.Equal(t, map[string]string{
					"headerLength": strconv.Itoa(len(strings.TrimSpace(tc.authorization))),
				}, unexpected[0].attrs)
			}

			require.NotEmpty(t, records)
			for _, r := range records {
				for _, f := range tc.forbidden {
					require.NotContains(t, r.message, f)
					for k, v := range r.attrs {
						require.NotContains(t, v, f, "attribute %q", k)
					}
				}
			}
			for _, f := range tc.forbidden {
				require.NotContains(t, text, f)
			}
		})
	}
}

// DW-508: a form parse failure is logged by its error type only; neither the
// error text nor the offending input fragments reach the log.
func TestBearerTokenUsageValidatorSchemeFormParseFailureLogsNoBody(t *testing.T) {
	t.Parallel()

	const token = "s3cretTokenValue9f2a7c"

	readErr := errors.New("read failed near " + token)

	cases := []struct {
		name          string
		rawQuery      string
		body          io.Reader
		forbidden     []string
		wantEscapeErr bool
		wantErrIs     error
		tokenFound    bool
	}{
		{name: "invalid escape", body: strings.NewReader("access_token=ab%zz"), forbidden: []string{"%zz"}, wantEscapeErr: true},
		{name: "escape holds token characters", body: strings.NewReader("access_token=%" + token), forbidden: []string{"%s3", token}, wantEscapeErr: true},
		{name: "invalid escape in query", rawQuery: "access_token=ab%zz", body: strings.NewReader("foo=bar"), forbidden: []string{"%zz"}, wantEscapeErr: true},
		{name: "semicolon separator", body: strings.NewReader("access_token=" + token + ";x"), forbidden: []string{token}},
		{name: "body read failure", body: iotest.ErrReader(readErr), forbidden: []string{token}, wantErrIs: readErr},
		{name: "valid body", body: strings.NewReader("access_token=" + token), forbidden: []string{token}, tokenFound: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newBearerSchemeCaptureHandler()
			req := httptest.NewRequest(http.MethodPost, "/", tc.body)
			req.URL.RawQuery = tc.rawQuery
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			result, err := NewBearerTokenUsageValidator(slog.New(h)).Validate(req)

			records, text := h.snapshot()

			var failures []bearerSchemeLogRecord
			for _, r := range records {
				if r.message == "validatePostBody fail" {
					failures = append(failures, r)
				}
			}

			if tc.tokenFound {
				require.NoError(t, err)
				require.NotNil(t, result)
				require.True(t, result.TokenFound)
				require.Equal(t, token, result.Token)
				require.Equal(t, validators_models.PostBody, result.UsageType)
				require.Empty(t, failures, "a parsed body must not log validatePostBody fail")
			} else {
				require.Error(t, err)
				require.Nil(t, result)
				if tc.wantEscapeErr {
					require.IsType(t, url.EscapeError(""), err)
				}
				if tc.wantErrIs != nil {
					require.ErrorIs(t, err, tc.wantErrIs)
				}

				wantType := fmt.Sprintf("%T", err)
				if tc.wantEscapeErr {
					wantType = "url.EscapeError"
				}
				require.Len(t, failures, 1, "the validatePostBody fail record must be emitted once")
				require.Equal(t, slog.LevelError, failures[0].level)
				require.Equal(t, map[string]string{"errorType": wantType}, failures[0].attrs)
			}

			require.NotEmpty(t, records)
			for _, r := range records {
				for _, f := range tc.forbidden {
					require.NotContains(t, r.message, f)
					for k, v := range r.attrs {
						require.NotContains(t, v, f, "attribute %q", k)
					}
				}
			}
			for _, f := range tc.forbidden {
				require.NotContains(t, text, f)
			}
		})
	}
}
