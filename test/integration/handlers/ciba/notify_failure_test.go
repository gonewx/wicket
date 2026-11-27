// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package ciba

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/handlers"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

const (
	notifyFailureLog      = "Backchannel authentication request notification failed"
	removalFailureLog     = "Backchannel authentication request removal failed"
	notifyFailureReason   = "injected-notify-detail"
	removalFailureReason  = "injected-removal-detail"
	notifyFailureEndpoint = "https://client.example/ciba-callback"
	notifyFailureToken    = "secret-notification-token"
)

// failingNotificationService fails every notification with an error text
// that carries the secrets of the request.
type failingNotificationService struct {
	requestID string
}

func (s *failingNotificationService) Notify(_ context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
	s.requestID = request.RequestId
	return fmt.Errorf("notify: %w", &url.Error{
		Op:  "Post",
		URL: request.ClientNotificationEndpoint,
		Err: fmt.Errorf("%s: %s %s", notifyFailureReason, request.RequestId, request.ClientNotificationToken),
	})
}

// removalFailingRequestStore is a request store whose removals all fail.
type removalFailingRequestStore struct {
	storage.BackchannelAuthenticationRequestStore
}

func (removalFailingRequestStore) RemoveBackchannelAuthenticationRequest(_ context.Context, requestID string) error {
	return errors.New(removalFailureReason + ": " + requestID)
}

// failingNotifyRouter routes the backchannel authentication endpoint to a
// handler over the request scope's services, with a request validator over
// the given store and notification service.
type failingNotifyRouter struct {
	store         storage.BackchannelAuthenticationRequestStore
	notifications services.BackchannelAuthenticationNotificationService
}

func (f failingNotifyRouter) Find(r *http.Request) (hosting.EndpointHandler, error) {
	if r.URL.Path != integration_common.BackchannelAuthenticationEndpoint {
		return nil, nil
	}
	scope := hosting.ScopeFrom(r.Context())
	validator := validators_impl.NewBackchannelAuthenticationRequestValidator(
		godi.GetRequired[*config_options.WicketOptions](scope),
		f.store,
		godi.GetRequired[validators.ResourceValidator](scope),
		godi.GetRequired[validators.BackchannelAuthenticationUserValidator](scope),
		f.notifications,
		godi.GetRequired[services.SystemClock](scope),
		godi.GetRequired[*slog.Logger](scope),
	)
	return handlers.NewBackchannelAuthenticationHandler(godi.GetRequired[validators.ClientSecretValidator](scope), validator), nil
}

// A failed ping notification is answered with the fixed 500 of the hosting
// middleware and the stored request is removed; a failed removal is logged
// and does not change the response.
func TestBackchannelAuthenticationNotifyFailureIsServerError(t *testing.T) {
	t.Parallel()

	for _, removalFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("removal fails %t", removalFails), func(t *testing.T) {
			t.Parallel()

			p := newCibaPipeline(&capturingUserValidator{subject: "123"}, func(p *integration_common.WicketPipeline) {
				p.Clients[0].BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
				p.Clients[0].ClientNotificationEndpoint = notifyFailureEndpoint
			})
			t.Cleanup(p.TestServer.Close)
			p.Options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			p.Root.ServerConfig().SetLogger(logger)
			requests := storage_memory.NewMemoryBackchannelAuthenticationRequestStore()
			notifications := &failingNotificationService{}
			router := failingNotifyRouter{store: requests, notifications: notifications}
			if removalFails {
				router.store = removalFailingRequestStore{BackchannelAuthenticationRequestStore: requests}
			}
			server := httptest.NewServer(hosting.ScopeMiddleware(p.Root)(hosting.NewMiddleware(logger, router).Use(http.NotFoundHandler())))
			t.Cleanup(server.Close)

			response, err := server.Client().PostForm(server.URL+integration_common.BackchannelAuthenticationEndpoint, url.Values{
				"client_id":                 {"client1"},
				"client_secret":             {"secret"},
				"scope":                     {"openid scope1"},
				"login_hint":                {"bob"},
				"client_notification_token": {notifyFailureToken},
			})
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if response.StatusCode != http.StatusInternalServerError || string(body) != "Internal Server Error\n" {
				t.Fatalf("response = %d %q, want the fixed 500", response.StatusCode, body)
			}
			if cacheControl := response.Header.Get("Cache-Control"); !strings.Contains(cacheControl, "no-store") {
				t.Fatalf("Cache-Control = %q, want no-store", cacheControl)
			}
			if notifications.requestID == "" {
				t.Fatal("no notification was attempted")
			}
			stored, err := requests.FindBackchannelAuthenticationRequest(context.Background(), notifications.requestID)
			if removalFails && (err != nil || stored == nil) || !removalFails && !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("stored request = %v, %v; want kept = %t", stored, err, removalFails)
			}

			record := logs.String()
			if strings.Count(record, "level=ERROR msg=\""+notifyFailureLog+"\" clientId=client1 error=") != 1 ||
				strings.Count(record, notifyFailureReason) != 1 {
				t.Fatalf("log = %q, want one notification failure for the client", record)
			}
			wantRemovals := 0
			if removalFails {
				wantRemovals = 1
			}
			// DW-614: the removal is a store failure, logged with the Go
			// type of the store error only.
			if strings.Count(record, "level=ERROR msg=\""+removalFailureLog+"\" clientId=client1 errorType=*errors.errorString") != wantRemovals ||
				strings.Contains(record, removalFailureReason) {
				t.Fatalf("log = %q, want %d removal failures", record, wantRemovals)
			}
			for _, secret := range []string{notifications.requestID, notifyFailureToken, notifyFailureEndpoint} {
				if strings.Contains(record, secret) {
					t.Fatalf("log = %q, carries %q", record, secret)
				}
			}
			if !strings.Contains(record, "hosting: endpoint handler failed") {
				t.Fatalf("log = %q, want the hosting middleware record", record)
			}
		})
	}
}

// refusingNotificationTransport captures the auth_req_id of a ping
// notification and answers it with a non-2xx status.
type refusingNotificationTransport struct {
	requestID string
}

func (t *refusingNotificationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	defer func() { _ = r.Body.Close() }()
	var body struct {
		AuthReqID string `json:"auth_req_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	t.requestID = body.AuthReqID
	return &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// The container-wired endpoint, with the default notification service,
// removes the request from the configured store when the client's
// notification endpoint refuses the notification.
func TestBackchannelAuthenticationNotifyFailureRemovesFromConfiguredStore(t *testing.T) {
	t.Parallel()

	requests := storage_memory.NewMemoryBackchannelAuthenticationRequestStore()
	transport := &refusingNotificationTransport{}
	p := newCibaPipeline(&capturingUserValidator{subject: "123"}, func(p *integration_common.WicketPipeline) {
		p.Clients[0].BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
		p.Clients[0].ClientNotificationEndpoint = notifyFailureEndpoint
		cfg := p.Root.ServerConfig()
		cfg.SetBackchannelAuthenticationRequestStore(requests)
		cfg.SetBackchannelAuthenticationNotificationHttpClient(&http.Client{Transport: transport})
	})
	t.Cleanup(p.TestServer.Close)
	p.Options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}

	response, err := p.BackChannelClient.PostForm(p.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, url.Values{
		"client_id":                 {"client1"},
		"client_secret":             {"secret"},
		"scope":                     {"openid scope1"},
		"login_hint":                {"bob"},
		"client_notification_token": {notifyFailureToken},
	})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if response.StatusCode != http.StatusInternalServerError || string(body) != "Internal Server Error\n" {
		t.Fatalf("response = %d %q, want the fixed 500", response.StatusCode, body)
	}
	if cacheControl := response.Header.Get("Cache-Control"); !strings.Contains(cacheControl, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", cacheControl)
	}
	if transport.requestID == "" {
		t.Fatal("no notification was attempted")
	}
	if _, err := requests.FindBackchannelAuthenticationRequest(context.Background(), transport.requestID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("find error = %v, want %v", err, storage.ErrNotFound)
	}
}

// With no host-injected client, the container-wired endpoint does not follow a
// redirect of the notification endpoint: the notification fails, the target
// receives nothing and the stored request is removed.
func TestBackchannelAuthenticationDefaultNotificationClientDoesNotFollowRedirect(t *testing.T) {
	t.Parallel()

	type notification struct{ path, requestID string }
	received := make(chan notification, 10)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AuthReqID string `json:"auth_req_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		received <- notification{r.URL.Path, body.AuthReqID}
		if r.URL.Path == "/notify" {
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
	}))
	t.Cleanup(endpoint.Close)

	requests := storage_memory.NewMemoryBackchannelAuthenticationRequestStore()
	p := newCibaPipeline(&capturingUserValidator{subject: "123"}, func(p *integration_common.WicketPipeline) {
		p.Clients[0].BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
		p.Clients[0].ClientNotificationEndpoint = endpoint.URL + "/notify"
		p.Root.ServerConfig().SetBackchannelAuthenticationRequestStore(requests)
	})
	t.Cleanup(p.TestServer.Close)
	p.Options.BackchannelAuthentication.AllowedDeliveryModes = []string{wicket.BackchannelTokenDeliveryModesPing}

	response, err := p.BackChannelClient.PostForm(p.TestServer.URL+integration_common.BackchannelAuthenticationEndpoint, url.Values{
		"client_id":                 {"client1"},
		"client_secret":             {"secret"},
		"scope":                     {"openid scope1"},
		"login_hint":                {"bob"},
		"client_notification_token": {notifyFailureToken},
	})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if response.StatusCode != http.StatusInternalServerError || string(body) != "Internal Server Error\n" {
		t.Fatalf("response = %d %q, want the fixed 500", response.StatusCode, body)
	}
	if len(received) != 1 {
		t.Fatalf("notification requests = %d, want 1", len(received))
	}
	got := <-received
	if got.path != "/notify" || got.requestID == "" {
		t.Fatalf("notification = %+v, want /notify with an auth_req_id", got)
	}
	if _, err := requests.FindBackchannelAuthenticationRequest(context.Background(), got.requestID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("find error = %v, want %v", err, storage.ErrNotFound)
	}
}
