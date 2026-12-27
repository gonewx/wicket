// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/auth"
)

// wrappedWriter is a writer a middleware puts around another one. It cannot be
// compared.
type wrappedWriter struct {
	http.ResponseWriter
	notes []string
}

// failingSpy keeps the writer it is given also when Initialize fails.
type failingSpy struct {
	spyHandler
	err error
}

func (h *failingSpy) Initialize(request *http.Request, response http.ResponseWriter, scheme *auth.Scheme) error {
	_ = h.spyHandler.Initialize(request, response, scheme)
	return h.err
}

func newFailingSpy(t *testing.T) (*failingSpy, *HandlerProvider) {
	t.Helper()
	schemes := NewSchemeProvider(auth.NewOptions())
	require.NoError(t, schemes.AddScheme(auth.NewScheme("k1", "handler")))
	spy := &failingSpy{}
	provider := newKeyedProvider()
	provider.factories["k1"] = func() auth.Handler { return spy }
	return spy, NewHandlerProvider(schemes, provider)
}

func TestHandlerProviderFollowsTheWriter(t *testing.T) {
	t.Parallel()

	spy, handlers := newFailingSpy(t)
	first := httptest.NewRequest(http.MethodGet, "/app/page", nil)
	outer := httptest.NewRecorder()
	get := func(request *http.Request, writer http.ResponseWriter) {
		t.Helper()
		handler, err := handlers.GetHandler(request, writer, "k1")
		require.NoError(t, err)
		require.Same(t, spy, handler)
	}
	get(first, outer)

	later := httptest.NewRequest(http.MethodGet, "/page", nil)
	get(later, outer)
	require.Equal(t, 1, spy.initialized, "the same writer keeps the handler as it is")

	inner := &wrappedWriter{ResponseWriter: outer}
	get(later, inner)
	require.Equal(t, 2, spy.initialized)
	require.Same(t, inner, spy.gotResponse)
	require.Same(t, first, spy.gotRequest, "the handler keeps the request it was made for")

	get(later, nil)
	require.Equal(t, 2, spy.initialized)
	require.Same(t, inner, spy.gotResponse, "without a writer the last one stays")

	get(later, wrappedWriter{ResponseWriter: outer})
	get(later, wrappedWriter{ResponseWriter: outer})
	require.Equal(t, 4, spy.initialized, "writers that cannot be compared count as changed")
}

func TestHandlerProviderInitializesAgainAfterAFailure(t *testing.T) {
	t.Parallel()

	spy, handlers := newFailingSpy(t)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	outer := httptest.NewRecorder()
	_, err := handlers.GetHandler(request, outer, "k1")
	require.NoError(t, err)

	spy.err = errors.New("options are missing")
	inner := &wrappedWriter{ResponseWriter: outer}
	for _, writer := range []http.ResponseWriter{inner, inner, outer, nil} {
		_, err = handlers.GetHandler(request, writer, "k1")
		require.ErrorIs(t, err, spy.err)
	}

	spy.err = nil
	_, err = handlers.GetHandler(request, nil, "k1")
	require.NoError(t, err)
	require.Same(t, outer, spy.gotResponse, "without a writer the last one stays")
	initialized := spy.initialized
	_, err = handlers.GetHandler(request, outer, "k1")
	require.NoError(t, err)
	require.Equal(t, initialized, spy.initialized)
}
