// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/storage"
)

const storeSecret = "connection-password"

// failingValues is a valuesStore whose reads can be made to fail.
type failingValues struct {
	valuesStore
	answer func() (*messages.Message[url.Values], error)
}

func (s *failingValues) Read(ctx context.Context, handle string) (*messages.Message[url.Values], error) {
	if s.answer != nil {
		return s.answer()
	}
	return s.valuesStore.Read(ctx, handle)
}

func withFailingValues(store *failingValues) sceneOptions {
	store.stored = map[string]url.Values{}
	return sceneOptions{configure: func(root *di.Root) { root.ServerConfig().SetAuthorizationParametersMessageStore(store) }}
}

func TestUnreadableStoredParametersAreAServerError(t *testing.T) {
	store := &failingValues{}
	inBubble(t, withFailingValues(store), func(t *testing.T, s *loginScene) {
		login := s.startAtLogin(nil)
		s.authenticate("alice")
		s.logs.reset()
		store.answer = func() (*messages.Message[url.Values], error) { return nil, errors.New(storeSecret) }
		result := s.open(login.returnUrl)
		require.Equal(t, http.StatusInternalServerError, result.status, "%+v", result)
		require.NotContains(t, result.body, storeSecret)
		var logged string
		for _, record := range s.logs.find(slog.LevelError, "") {
			logged += record.String()
		}
		require.Contains(t, logged, "read authorization parameters")
		require.NotContains(t, logged, storeSecret)

		// The same address goes on once the store is back.
		store.answer = nil
		s.requireCode(s.open(login.returnUrl))
	})
}

func TestMissingStoredParametersAreNamed(t *testing.T) {
	for name, answer := range map[string]func() (*messages.Message[url.Values], error){
		"not found":  func() (*messages.Message[url.Values], error) { return nil, storage.ErrNotFound },
		"nil":        func() (*messages.Message[url.Values], error) { return nil, nil },
		"no data":    func() (*messages.Message[url.Values], error) { return messages.NewMessage[url.Values](nil), nil },
		"empty data": func() (*messages.Message[url.Values], error) { return messages.NewMessage(url.Values{}), nil },
	} {
		t.Run(name, func(t *testing.T) {
			store := &failingValues{}
			inBubble(t, withFailingValues(store), func(t *testing.T, s *loginScene) {
				login := s.startAtLogin(nil)
				s.authenticate("alice")
				s.logs.reset()
				store.answer = answer
				result := s.open(login.returnUrl)
				s.requirePage(result, "error")
				s.requireError(result, wicket.AuthorizeErrorsInvalidRequest)
				require.Equal(t, "The stored authorization request was not found", result.description)
				found := s.logs.find(slog.LevelInfo, "stored authorization request was not found")
				require.Len(t, found, 1)
				address, err := url.Parse(login.returnUrl)
				require.NoError(t, err)
				handle := address.Query().Get(wicket.AuthorizationParamsStoreMessageStoreIdParameterName)
				require.NotEmpty(t, handle)
				require.NotContains(t, found[0].String(), handle)
				// Anyone can cause it, so nothing asks for attention.
				require.Empty(t, s.logs.find(slog.LevelWarn, ""))
				require.Empty(t, s.logs.find(slog.LevelError, ""))

				// A page of the host gets no request and no error.
				response := s.get("/host/consent?" + url.Values{"returnUrl": {login.returnUrl}}.Encode())
				require.Equal(t, http.StatusBadRequest, response.StatusCode)
			})
		})
	}
}

// A return address may carry the parameters although a store is configured.
func TestReturnAddressWithoutHandleIsReadInBothPlaces(t *testing.T) {
	inBubble(t, sceneOptions{form: formStored}, func(t *testing.T, s *loginScene) {
		login := s.startAtLogin(nil)
		s.authenticate("alice")
		address := "/connect/authorize/callback?" + s.returned(login.returnUrl).Encode()
		s.consent(address, "grant")
		s.requireCode(s.open(address))
	})
}
