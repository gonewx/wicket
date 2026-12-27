// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/test/common"
)

// TestSharedOptionsServeConcurrentLogins starts and finishes logins of several
// requests at once with one options value, as a shared options monitor hands
// it out. Run it with the race detector.
func TestSharedOptionsServeConcurrentLogins(t *testing.T) {
	t.Parallel()

	options := NewRemoteOptions()
	options.SetCallbackPath("/signin-ext")
	expiration := time.Hour
	options.correlationCookieBuilder.Expiration = &expiration
	handler := func(request *http.Request, response http.ResponseWriter) *RemoteHandler[*RemoteOptions] {
		clock := common.NewMockSystemClock()
		clock.SetNow(loginTestStart)
		h := newCorrelationTestHandler(clock, request, response)
		h.Options = options
		return h
	}

	var done sync.WaitGroup
	for range 32 {
		done.Go(func() {
			properties := auth.NewProperties()
			recorder := httptest.NewRecorder()
			if !assert.NoError(t, handler(httptest.NewRequest(http.MethodGet, "/challenge", nil), recorder).GenerateCorrelationId(properties)) {
				return
			}
			callback := httptest.NewRequest(http.MethodGet, "/signin-ext", nil)
			for _, cookie := range recorder.Result().Cookies() {
				callback.AddCookie(cookie)
			}
			valid, err := handler(callback, httptest.NewRecorder()).ValidateCorrelationId(properties)
			assert.NoError(t, err)
			assert.True(t, valid)
		})
	}
	done.Wait()
}
