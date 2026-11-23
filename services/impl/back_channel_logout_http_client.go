// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package impl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// backChannelLogoutDrainLimit caps how many bytes of a response body are read
// before it is closed, so small responses let the connection be reused while a
// large body is not read in full; the time spent reading is bounded by the
// post's deadline.
const backChannelLogoutDrainLimit = 64 << 10

// BackChannelLogoutHttpClient Models making HTTP requests for back-channel logout notification.
type BackChannelLogoutHttpClient struct {
	client *http.Client
	logger *slog.Logger

	// timeout bounds a single post, together with the client's own timeout:
	// whichever expires first ends the post.
	timeout time.Duration
}

// NewBackChannelLogoutHttpClient Creates a new instance of BackChannelLogoutHttpClient.
//
// A non-nil client is shallow-copied and the copy never follows redirects: a
// 307/308 would otherwise resend the form carrying the logout token to a
// location other than the registered logout URI. The copy keeps the client's
// Transport, Timeout and Jar; its CheckRedirect is replaced (the host's own
// CheckRedirect is never called), and the host's client is left unmodified.
func NewBackChannelLogoutHttpClient(logger *slog.Logger, client *http.Client) *BackChannelLogoutHttpClient {
	if client != nil {
		copied := *client
		copied.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &copied
	}
	return &BackChannelLogoutHttpClient{
		client:  client,
		logger:  logger,
		timeout: BackChannelLogoutTimeout,
	}
}

// Post Posts the payload to the target as an application/x-www-form-urlencoded
// form. Each post is bounded by BackChannelLogoutTimeout, or by the client's own
// timeout when it is shorter, and the response body is always closed. 200 and
// 204 (OIDC Back-Channel Logout 1.0 §2.8) are success; any other status,
// including every 3xx (redirects are never followed), is returned as an error
// carrying the status code. Failures are not logged here: the returned error
// wraps the cause and the caller logs it once.
func (c *BackChannelLogoutHttpClient) Post(target string, payload url.Values) error {
	if c == nil || c.client == nil {
		return errors.New("back-channel logout: no HTTP client configured")
	}
	logger := c.logger
	if logger == nil {
		logger = slog.Default()
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = BackChannelLogoutTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(payload.Encode()))
	if err != nil {
		return fmt.Errorf("create back-channel logout request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("post back-channel logout: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, backChannelLogoutDrainLimit))
		_ = response.Body.Close()
	}()

	switch response.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		logger.Debug("Response from back-channel logout endpoint", slog.String("url", target), slog.Int("status", response.StatusCode))
		return nil
	default:
		return fmt.Errorf("back-channel logout endpoint responded with status %d", response.StatusCode)
	}
}
