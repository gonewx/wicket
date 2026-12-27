// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// The mistakes made while a client is set up are answered on the error page
// of the host only, so their reason has to be in the log.
func TestRefusedParametersAreLogged(t *testing.T) {
	log := &recordedLog{}
	h := tokenServer(t, func(s *setup) {
		s.config.SetLogger(slog.New(log))
		_ = s.client.SetAllowedGrantTypes([]string{"authorization_code"})
		s.client.RedirectUris = []string{"https://app.example/cb"}
	})
	valid, err := url.Parse(authorizeUrl)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(url.Values)
		err    error
	}{
		"redirect_uri":  {func(q url.Values) { q.Set("redirect_uri", "https://attacker.example/cb") }, wicket.AuthorizeErrorsInvalidRequest},
		"PKCE":          {func(q url.Values) { q.Del("code_challenge") }, wicket.AuthorizeErrorsInvalidRequest},
		"scope":         {func(q url.Values) { q.Set("scope", "openid unregistered") }, wicket.AuthorizeErrorsInvalidScope},
		"response_type": {func(q url.Values) { q.Set("response_type", "secret-code") }, wicket.AuthorizeErrorsUnsupportedResponseType},
		"repeated":      {func(q url.Values) { q.Add("state", "one"); q.Add("state", "two") }, wicket.AuthorizeErrorsInvalidRequest},
	} {
		t.Run(name, func(t *testing.T) {
			address := *valid
			query := address.Query()
			tc.change(query)
			address.RawQuery = query.Encode()
			log.take()

			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, address.String(), nil))

			var refusals []recordedEntry
			for _, record := range log.take() {
				if record.message == "authorization request refused" {
					refusals = append(refusals, record)
				}
			}
			if len(refusals) != 1 {
				t.Fatalf("%d refusals logged, want one: %v", len(refusals), refusals)
			}
			got := refusals[0]
			if got.level != slog.LevelInfo || got.attrs["error"].Any() != any(tc.err) || got.attrs["description"].String() == "" {
				t.Errorf("%v, want INFO with %q and a description", got, tc.err)
			}
			if strings.Contains(got.String(), "attacker") || strings.Contains(got.String(), "unregistered") || strings.Contains(got.String(), "secret-code") {
				t.Errorf("the record repeats what the request sent: %v", got)
			}
		})
	}
}
