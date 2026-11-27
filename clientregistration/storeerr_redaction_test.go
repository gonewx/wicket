// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gonewx/wicket/test/storeerrecho"
)

// TestStoreErrRedactionHandlerProcess drives each client registration store
// call of handler.Process into an echoing failure: registration (POST),
// loading the registration of a configuration request, rotating the secret
// of a read (GET), writing an update (PUT) and removing the registration
// (DELETE). Each answers 500 with the fixed body, and neither the body nor
// the log carries the echo marker, the client secret, the registration
// access token or its digest; the client id appears only as the log's
// client_id attribute. Configuration request failures log the store error's
// type under errorType; a registration failure logs "register client: <type>"
// under error (DW-614).
func TestStoreErrRedactionHandlerProcess(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		method    string
		fail      string
		body      func(clientId string) string
		wantLog   string
		configure bool
	}{
		{
			name:    "POST/RegisterClient",
			method:  http.MethodPost,
			fail:    "RegisterClient",
			body:    func(string) string { return httpsClientMetadata },
			wantLog: "errorType=*storeerrecho.Error",
		},
		{
			name:      "GET/FindClientRegistration",
			method:    http.MethodGet,
			fail:      "FindClientRegistration",
			wantLog:   "errorType=*storeerrecho.Error",
			configure: true,
		},
		{
			name:      "GET/UpdateClientRegistration",
			method:    http.MethodGet,
			fail:      "UpdateClientRegistration",
			wantLog:   "errorType=*storeerrecho.Error",
			configure: true,
		},
		{
			name:   "PUT/UpdateClientRegistration",
			method: http.MethodPut,
			fail:   "UpdateClientRegistration",
			body: func(clientId string) string {
				return redirectUriUpdate(clientId, "https://app.example/cb2")
			},
			wantLog:   "errorType=*storeerrecho.Error",
			configure: true,
		},
		{
			name:      "DELETE/RemoveClientRegistration",
			method:    http.MethodDelete,
			fail:      "RemoveClientRegistration",
			wantLog:   "errorType=*storeerrecho.Error",
			configure: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, fixtureOptions{})
			registered := f.register(t, httpsClientMetadata)
			requireCreated(t, registered)
			clientId, _ := registered.field("client_id").(string)
			secret, _ := registered.field("client_secret").(string)
			token, _ := registered.field("registration_access_token").(string)
			secrets := []string{secret, token, RegistrationAccessTokenDigest(token)}

			echo := &storeerrecho.ClientRegistrationStore{Inner: f.store, Fail: storeerrecho.Only(tc.fail)}
			f.handler.services.Store = echo

			var header http.Header
			target := ""
			if tc.configure {
				header = bearer(token)
				target = clientId
			}
			body := ""
			contentType := ""
			if tc.body != nil {
				body = tc.body(clientId)
				contentType = "application/json"
			}
			r := f.sendTo(t, tc.method, target, contentType, body, header)

			if failed := echo.Failed(); len(failed) != 1 || failed[0] != tc.fail {
				t.Fatalf("failed = %v, want [%s]", failed, tc.fail)
			}
			if r.status != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500: %s", r.status, r.raw)
			}
			if leaks := storeerrecho.Leaks(r.raw, append(secrets, clientId)...); len(leaks) > 0 {
				t.Fatalf("response %q leaks %v", r.raw, leaks)
			}
			logs := f.logs.String()
			if !strings.Contains(logs, tc.wantLog) {
				t.Fatalf("log %q does not carry %s", logs, tc.wantLog)
			}
			if leaks := storeerrecho.Leaks(logs, secrets...); len(leaks) > 0 {
				t.Fatalf("log %q leaks %v", logs, leaks)
			}
			// The client id is a log attribute of configuration requests;
			// anywhere else it is a leak.
			if leaks := storeerrecho.Leaks(strings.ReplaceAll(logs, "client_id="+clientId, ""), clientId); len(leaks) > 0 {
				t.Fatalf("log %q leaks %v", logs, leaks)
			}
		})
	}
}
