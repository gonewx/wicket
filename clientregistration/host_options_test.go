// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientregistration"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	storage_memory "github.com/gonewx/wicket/storage/memory"
)

// hostServer serves a container assembled by di.NewRoot with dynamic client
// registration enabled through the wicket middleware. prefixes, when not
// nil, replace the redirect URI prefixes of the container's validation
// options, as a host rewrites them.
func hostServer(t *testing.T, prefixes []string) *httptest.Server {
	t.Helper()
	root, err := di.NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if prefixes != nil {
		godi.GetRequired[*config_options.WicketOptions](root).Validation.InvalidRedirectUriPrefixes = prefixes
	}
	cfg := root.ServerConfig()
	cfg.SetClientRegistrationStore(storage_memory.NewMemoryClientRegistrationStore())
	cfg.AllowInMemoryFallback()
	clientregistration.Enable(cfg, clientregistration.Options{Admission: clientregistration.OpenRegistration()})
	cfg.Freeze()

	router := godi.GetRequired[hosting.EndpointRouter](root)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := hosting.ScopeMiddleware(root)(hosting.NewMiddleware(logger, router).Use(http.NotFoundHandler()))
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

// hostResponse is the status and JSON body of a response.
type hostResponse struct {
	status int
	body   map[string]any
}

func hostSend(t *testing.T, server *httptest.Server, method, clientId, token, body string) hostResponse {
	t.Helper()
	target := server.URL + "/" + wicket.ProtocolRoutePathsClientRegistration
	if clientId != "" {
		target += "?" + url.Values{"client_id": {clientId}}.Encode()
	}
	request, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	r := hostResponse{status: response.StatusCode}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(raw, &r.body); err != nil {
			t.Fatalf("unmarshal %q: %v", raw, err)
		}
	}
	return r
}

func redirectUriBody(uri string) string {
	return `{"redirect_uris":["` + uri + `"]}`
}

// requireHostStatus checks the status of r and, for a 400, that its error
// code is code.
func requireHostStatus(t *testing.T, r hostResponse, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d: %v", r.status, status, r.body)
	}
	if status == http.StatusBadRequest && r.body["error"] != code {
		t.Fatalf("error = %v, want %s", r.body["error"], code)
	}
}

// requireHostOutcome registers a client with uri through the route of
// server, then registers one with an https redirection URI and updates it to
// uri, and checks that both answer as accepted says.
func requireHostOutcome(t *testing.T, server *httptest.Server, uri string, accepted bool) {
	t.Helper()
	registered, updated := http.StatusBadRequest, http.StatusBadRequest
	if accepted {
		registered, updated = http.StatusCreated, http.StatusOK
	}
	requireHostStatus(t, hostSend(t, server, http.MethodPost, "", "", redirectUriBody(uri)), registered, wicket.ClientRegistrationErrorsInvalidRedirectUri)

	created := hostSend(t, server, http.MethodPost, "", "", redirectUriBody("https://app.example/cb"))
	requireHostStatus(t, created, http.StatusCreated, "")
	clientId, _ := created.body["client_id"].(string)
	token, _ := created.body["registration_access_token"].(string)
	update := `{"client_id":"` + clientId + `","redirect_uris":["` + uri + `"]}`
	requireHostStatus(t, hostSend(t, server, http.MethodPut, clientId, token, update), updated, wicket.ClientRegistrationErrorsInvalidRedirectUri)

	read := hostSend(t, server, http.MethodGet, clientId, token, "")
	requireHostStatus(t, read, http.StatusOK, "")
	want := "https://app.example/cb"
	if accepted {
		want = uri
	}
	if uris, _ := read.body["redirect_uris"].([]any); len(uris) != 1 || uris[0] != want {
		t.Fatalf("redirect_uris = %v, want [%s]", read.body["redirect_uris"], want)
	}
}

func TestRegistrationRouteFollowsTheHostValidationOptions(t *testing.T) {
	t.Parallel()

	t.Run("default options", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, nil)
		requireHostOutcome(t, server, "com.example.app:/cb", true)
		requireHostOutcome(t, server, "data:text/html,x", false)
	})
	t.Run("an added prefix is refused", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, []string{"com.example.", "data:"})
		requireHostOutcome(t, server, "com.example.app:/cb", false)
		requireHostOutcome(t, server, "COM.EXAMPLE.app:/cb", false)
		requireHostOutcome(t, server, "data:text/html,x", false)
	})
	t.Run("a replaced list accepts what the default options refuse", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, []string{"javascript:"})
		requireHostOutcome(t, server, "ftp://files.example/cb", true)
		requireHostOutcome(t, server, "javascript:alert(1)", false)
	})
	t.Run("an empty list falls back to the default options", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, []string{})
		requireHostOutcome(t, server, "data:text/html,x", false)
		requireHostOutcome(t, server, "ftp://files.example/cb", false)
		requireHostOutcome(t, server, "com.example.app:/cb", true)
	})
}

// requireHostMemberRefused registers a client with member set to value
// through the route of server, then registers one without it and updates it
// to value, and checks that both are refused with invalid_client_metadata
// and that the update leaves the registration as it was.
func requireHostMemberRefused(t *testing.T, server *httptest.Server, member, value string) {
	t.Helper()
	metadata, err := json.Marshal(map[string]any{"redirect_uris": []string{"https://app.example/cb"}, member: value})
	if err != nil {
		t.Fatal(err)
	}
	refused := hostSend(t, server, http.MethodPost, "", "", string(metadata))
	requireHostStatus(t, refused, http.StatusBadRequest, wicket.ClientRegistrationErrorsInvalidClientMetadata)
	if description, _ := refused.body["error_description"].(string); !strings.HasPrefix(description, member+" ") {
		t.Fatalf("error_description = %q, want it to start with %s", description, member)
	}

	created := hostSend(t, server, http.MethodPost, "", "", redirectUriBody("https://app.example/cb"))
	requireHostStatus(t, created, http.StatusCreated, "")
	clientId, _ := created.body["client_id"].(string)
	token, _ := created.body["registration_access_token"].(string)
	update, err := json.Marshal(map[string]any{"client_id": clientId, "redirect_uris": []string{"https://app.example/cb"}, member: value})
	if err != nil {
		t.Fatal(err)
	}
	requireHostStatus(t, hostSend(t, server, http.MethodPut, clientId, token, string(update)), http.StatusBadRequest, wicket.ClientRegistrationErrorsInvalidClientMetadata)

	read := hostSend(t, server, http.MethodGet, clientId, token, "")
	requireHostStatus(t, read, http.StatusOK, "")
	if _, present := read.body[member]; present {
		t.Fatalf("%s = %v after a refused update", member, read.body[member])
	}
}

func TestRegistrationRouteRefusesSchemesOfDisplayedUris(t *testing.T) {
	t.Parallel()

	members := []string{"client_uri", "logo_uri", "backchannel_logout_uri"}
	t.Run("default assembly", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, nil)
		for _, member := range members {
			for _, value := range []string{"javascript:alert(1)", "DATA:text/html,x", " javascript:x", "java\tscript:x"} {
				requireHostMemberRefused(t, server, member, value)
			}
		}
	})
	t.Run("an added prefix", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, []string{"com.example."})
		requireHostMemberRefused(t, server, "client_uri", "com.example.app:/x")
	})
	t.Run("an https or http URI is accepted", func(t *testing.T) {
		t.Parallel()
		server := hostServer(t, nil)
		for _, member := range members {
			for _, value := range []string{"https://app.example/x", "http://app.example/x"} {
				metadata, err := json.Marshal(map[string]any{"redirect_uris": []string{"https://app.example/cb"}, member: value})
				if err != nil {
					t.Fatal(err)
				}
				created := hostSend(t, server, http.MethodPost, "", "", string(metadata))
				requireHostStatus(t, created, http.StatusCreated, "")
				if created.body[member] != value {
					t.Fatalf("%s = %v, want %s", member, created.body[member], value)
				}
			}
		}
	})
}
