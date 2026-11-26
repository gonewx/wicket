// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// BackchannelAuthenticationNotificationTimeout is the timeout of the default
// HTTP client used to post CIBA ping notifications.
const BackchannelAuthenticationNotificationTimeout = 5 * time.Second

type BackchannelAuthenticationThrottlingService struct {
	options *config_options.WicketOptions
	clock   services.SystemClock
}

func NewBackchannelAuthenticationThrottlingService(options *config_options.WicketOptions, clock services.SystemClock) *BackchannelAuthenticationThrottlingService {
	return &BackchannelAuthenticationThrottlingService{options: options, clock: clock}
}

func (s *BackchannelAuthenticationThrottlingService) ShouldSlowDown(requestID string, request *storage_models.BackchannelAuthenticationRequest) (bool, error) {
	if request == nil {
		return false, errors.New("backchannel authentication request is required")
	}
	now := s.clock.Now()
	if request.LastPollTime == nil {
		request.LastPollTime = &now
		return false, nil
	}
	interval := request.PollInterval
	if interval <= 0 {
		interval = s.options.BackchannelAuthentication.DefaultPollingInterval
	}
	if request.LastPollTime.Add(time.Duration(interval) * time.Second).After(now) {
		request.PollInterval = interval + s.options.BackchannelAuthentication.SlowDownIntervalIncrement
		request.LastPollTime = &now
		return true, nil
	}
	request.LastPollTime = &now
	return false, nil
}

type BackchannelAuthenticationNotificationService struct {
	client *http.Client
}

// NewBackchannelAuthenticationNotificationService creates the service that
// posts CIBA ping notifications with client. A non-nil client is used as is and
// never modified: no timeout is added to it, and it follows redirects according
// to its own policy. A nil client selects a new client with the timeout
// BackchannelAuthenticationNotificationTimeout that uses http.DefaultTransport
// and does not follow redirects, so that a 3xx answer is a Notify error and
// neither the auth_req_id nor the notification token reaches the redirect
// target; http.DefaultClient is not consulted.
func NewBackchannelAuthenticationNotificationService(client *http.Client) *BackchannelAuthenticationNotificationService {
	if client == nil {
		client = &http.Client{
			Timeout: BackchannelAuthenticationNotificationTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &BackchannelAuthenticationNotificationService{client: client}
}

func (s *BackchannelAuthenticationNotificationService) Notify(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
	if request == nil || request.ClientNotificationEndpoint == "" {
		return nil
	}
	body, err := json.Marshal(map[string]string{"auth_req_id": request.RequestId})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, request.ClientNotificationEndpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	if request.ClientNotificationToken != "" {
		req.Header.Set("authorization", "Bearer "+request.ClientNotificationToken)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New("backchannel authentication notification failed")
	}
	return nil
}
