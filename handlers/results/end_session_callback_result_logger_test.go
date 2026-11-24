// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	validators_models "github.com/gonewx/wicket/validators/models"
	"github.com/stretchr/testify/require"
)

// errEndSessionCallbackWrite is the sentinel returned by failingWriteRecorder.
var errEndSessionCallbackWrite = errors.New("end session callback write failed")

// failingWriteRecorder keeps a working Header map (Execute sets cache and CSP
// headers before writing) but fails every body write.
type failingWriteRecorder struct {
	*httptest.ResponseRecorder
}

func (failingWriteRecorder) Write([]byte) (int, error) {
	return 0, errEndSessionCallbackWrite
}

// capturedLogRecord is one log record seen by captureLogHandler.
type capturedLogRecord struct {
	level   slog.Level
	message string
	attrs   map[string]string
}

// captureLogHandler records every log record it handles.
type captureLogHandler struct {
	mu      sync.Mutex
	records []capturedLogRecord
}

func (h *captureLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureLogHandler) Handle(_ context.Context, r slog.Record) error {
	rec := capturedLogRecord{level: r.Level, message: r.Message, attrs: map[string]string{}}
	r.Attrs(func(attr slog.Attr) bool {
		rec.attrs[attr.Key] = attr.Value.String()
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, rec)
	return nil
}

func (h *captureLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureLogHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureLogHandler) snapshot() []capturedLogRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]capturedLogRecord(nil), h.records...)
}

// loggerScope is a Provider that resolves *slog.Logger, returning logger as is
// (which may be a typed nil), and *config_options.WicketOptions when options is
// set.
type loggerScope struct {
	logger  *slog.Logger
	options *config_options.WicketOptions
}

var (
	slogLoggerType    = reflect.TypeFor[*slog.Logger]()
	wicketOptionsType = reflect.TypeFor[*config_options.WicketOptions]()
)

func (s loggerScope) GetService(t reflect.Type) any {
	switch {
	case t == slogLoggerType:
		return s.logger
	case t == wicketOptionsType && s.options != nil:
		return s.options
	}
	return nil
}
func (s loggerScope) IsService(t reflect.Type) bool {
	return t == slogLoggerType || (t == wicketOptionsType && s.options != nil)
}
func (loggerScope) IsKeyedService(reflect.Type, any) bool    { return false }
func (loggerScope) GetKeyedService(reflect.Type, any) any    { return nil }
func (loggerScope) GetKeyedServices(reflect.Type, any) []any { return nil }
func (loggerScope) CreateScope() godi.Scope                  { return nil }
func (loggerScope) Close() error                             { return nil }

// useCapturingDefaultLogger replaces the global slog default with a capturing
// logger and restores the original default and the log package output and
// flags (which SetDefault rewrites) when the test ends. Because the global
// default is replaced, tests in this file must not call t.Parallel().
func useCapturingDefaultLogger(t *testing.T) *captureLogHandler {
	t.Helper()
	previous := slog.Default()
	previousWriter := log.Writer()
	previousFlags := log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	handler := &captureLogHandler{}
	slog.SetDefault(slog.New(handler))
	return handler
}

// executeFailingWrite runs a successful end session callback result against a
// writer whose body write fails, under the given request context.
func executeFailingWrite(t *testing.T, request *http.Request) error {
	t.Helper()
	test := newEndSessionCallbackResultTests()
	test.validationResult.FrontChannelLogoutUrls = []string{"http://foo"}

	var err error
	require.NotPanics(t, func() {
		err = test.subject.Execute(failingWriteRecorder{httptest.NewRecorder()}, request)
	})
	return err
}

func requireSingleWriteFailureRecord(t *testing.T, handler *captureLogHandler) {
	t.Helper()
	records := handler.snapshot()
	require.Len(t, records, 1)
	require.Equal(t, slog.LevelError, records[0].level)
	require.Equal(t, "Failed to write response", records[0].message)
	require.Equal(t, errEndSessionCallbackWrite.Error(), records[0].attrs["err"])
}

func TestEndSessionCallbackResultLoggerFromScopeLogsWriteFailure(t *testing.T) {
	// The scoped logger must be used even when the default would also capture.
	defaultHandler := useCapturingDefaultLogger(t)

	scoped := &captureLogHandler{}
	request := httptest.NewRequest(http.MethodGet, "https://server", nil)
	request = request.WithContext(hosting.ContextWithScope(request.Context(), loggerScope{logger: slog.New(scoped)}))

	err := executeFailingWrite(t, request)

	require.ErrorIs(t, err, errEndSessionCallbackWrite)
	requireSingleWriteFailureRecord(t, scoped)
	require.Empty(t, defaultHandler.snapshot())
}

func TestEndSessionCallbackResultLoggerExportedConstructorResolvesFromScope(t *testing.T) {
	defaultHandler := useCapturingDefaultLogger(t)

	validationResult := validators_models.NewEndSessionCallbackValidationResult()
	validationResult.FrontChannelLogoutUrls = []string{"http://foo"}
	subject := NewEndSessionCallbackResult(validationResult)

	scoped := &captureLogHandler{}
	scope := loggerScope{logger: slog.New(scoped), options: config_options.NewWicketOptions()}
	request := httptest.NewRequest(http.MethodGet, "https://server", nil)
	request = request.WithContext(hosting.ContextWithScope(request.Context(), scope))

	var err error
	require.NotPanics(t, func() {
		err = subject.Execute(failingWriteRecorder{httptest.NewRecorder()}, request)
	})

	require.ErrorIs(t, err, errEndSessionCallbackWrite)
	requireSingleWriteFailureRecord(t, scoped)
	require.Empty(t, defaultHandler.snapshot())
}

func TestEndSessionCallbackResultLoggerWithoutScopeFallsBackToDefault(t *testing.T) {
	handler := useCapturingDefaultLogger(t)

	request := httptest.NewRequest(http.MethodGet, "https://server", nil)

	err := executeFailingWrite(t, request)

	require.ErrorIs(t, err, errEndSessionCallbackWrite)
	requireSingleWriteFailureRecord(t, handler)
}

func TestEndSessionCallbackResultLoggerUnresolvedScopeFallsBackToDefault(t *testing.T) {
	handler := useCapturingDefaultLogger(t)

	request := withEmptyScope(httptest.NewRequest(http.MethodGet, "https://server", nil))

	err := executeFailingWrite(t, request)

	require.ErrorIs(t, err, errEndSessionCallbackWrite)
	requireSingleWriteFailureRecord(t, handler)
}

func TestEndSessionCallbackResultLoggerNilScopedLoggerFallsBackToDefault(t *testing.T) {
	handler := useCapturingDefaultLogger(t)

	request := httptest.NewRequest(http.MethodGet, "https://server", nil)
	request = request.WithContext(hosting.ContextWithScope(request.Context(), loggerScope{logger: nil}))

	err := executeFailingWrite(t, request)

	require.ErrorIs(t, err, errEndSessionCallbackWrite)
	requireSingleWriteFailureRecord(t, handler)
}

func TestEndSessionCallbackResultLoggerSuccessfulWriteLogsNothing(t *testing.T) {
	handler := useCapturingDefaultLogger(t)

	test := newEndSessionCallbackResultTests()
	test.validationResult.FrontChannelLogoutUrls = []string{"http://foo"}
	request := httptest.NewRequest(http.MethodGet, "https://server", nil)

	err := test.subject.Execute(test.writer, request)

	require.NoError(t, err)
	require.Equal(t, http.StatusOK, test.writer.Code)
	require.Empty(t, handler.snapshot())
}
