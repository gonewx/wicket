// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/cibaping"
	"github.com/gonewx/wicket/services"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// BackchannelAuthenticationNotificationTimeout bounds one CIBA ping
// notification, whatever client posts it.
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

// BackchannelAuthenticationNotificationService posts CIBA ping notifications
// (OpenID Connect CIBA Core 1.0, section 10.2). It is called for a decided
// request by BackchannelAuthenticationDecisionService, or by a host that wrote
// the decision to the store itself.
type BackchannelAuthenticationNotificationService struct {
	client *http.Client
}

// NewBackchannelAuthenticationNotificationService creates the service that
// posts CIBA ping notifications with client. A non-nil client is
// shallow-copied and the copy never follows redirects: following one would
// hand the auth_req_id and the notification token to the redirect target. The
// copy keeps the Transport, Timeout and Jar; the host's own CheckRedirect is
// never called, and the host's client is left unmodified. A nil client selects
// a new client that uses http.DefaultTransport and does not follow redirects
// either; http.DefaultClient is not consulted.
func NewBackchannelAuthenticationNotificationService(client *http.Client) *BackchannelAuthenticationNotificationService {
	posting := http.Client{Timeout: BackchannelAuthenticationNotificationTimeout}
	if client != nil {
		posting = *client
	}
	posting.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &BackchannelAuthenticationNotificationService{client: &posting}
}

// Notify posts the auth_req_id of request to its client, whatever the status
// of the request. A nil request and one of another delivery mode than ping send
// nothing. A record whose token or endpoint a notification must not be sent
// with is an error. The text of an error names neither the request id, the
// token nor the endpoint, except for its host and port; errors.Is and
// errors.As reach the cause.
func (s *BackchannelAuthenticationNotificationService) Notify(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
	if request == nil || request.DeliveryMode != wicket.BackchannelTokenDeliveryModesPing {
		return nil
	}
	if !cibaping.ValidToken(request.ClientNotificationToken) {
		return errors.New("backchannel authentication notification not sent: client_notification_token is missing or malformed")
	}
	if !cibaping.ValidEndpoint(request.ClientNotificationEndpoint) {
		return errors.New("backchannel authentication notification not sent: the notification endpoint is not an absolute https URL")
	}
	if err := s.post(ctx, request); err != nil {
		return redactBackchannelAuthenticationNotificationError(err, request)
	}
	return nil
}

func (s *BackchannelAuthenticationNotificationService) post(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
	ctx, cancel := context.WithTimeout(ctx, BackchannelAuthenticationNotificationTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]string{"auth_req_id": request.RequestId})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, request.ClientNotificationEndpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+request.ClientNotificationToken)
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

// redactedNotificationError is a notification error behind a text without the
// secrets of the request.
type redactedNotificationError struct {
	text string
	err  error
}

func (e *redactedNotificationError) Error() string { return e.text }

func (e *redactedNotificationError) Unwrap() error { return e.err }

// redactBackchannelAuthenticationNotificationError returns err behind a text
// without the request id, the notification token and the notification endpoint
// of request, its path and query included; the host and port stay. A
// *url.Error anywhere in the chain is replaced by the error it wraps, since its
// own text carries the URL.
func redactBackchannelAuthenticationNotificationError(err error, request *storage_models.BackchannelAuthenticationRequest) error {
	described := err
	var urlErr *url.Error
	for errors.As(described, &urlErr) && urlErr.Err != nil {
		described = urlErr.Err
	}
	replacements := map[string]string{}
	add := func(secrets ...string) {
		for _, secret := range secrets {
			if secret != "" && secret != "/" {
				replacements[secret] = "[redacted]"
			}
		}
	}
	if endpoint, parseErr := url.Parse(request.ClientNotificationEndpoint); parseErr == nil {
		add(endpoint.RequestURI(), endpoint.EscapedPath(), endpoint.Path, endpoint.RawQuery, endpoint.Fragment)
		for _, values := range endpoint.Query() {
			for _, value := range values {
				add(value, url.QueryEscape(value))
			}
		}
		if endpoint.Host != "" {
			// A short query value must not make the host unreadable.
			replacements[endpoint.Host] = endpoint.Host
			replacements[endpoint.Hostname()] = endpoint.Hostname()
		}
	}
	add(request.RequestId, request.ClientNotificationToken, request.ClientNotificationEndpoint)
	delete(replacements, "")
	// Longest first: a value that is a prefix of another must not leave the
	// rest of the longer one behind.
	keys := slices.SortedFunc(maps.Keys(replacements), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b))
	})
	pairs := make([]string, 0, 2*len(keys))
	for _, key := range keys {
		pairs = append(pairs, key, replacements[key])
	}
	return &redactedNotificationError{text: strings.NewReplacer(pairs...).Replace(described.Error()), err: err}
}
