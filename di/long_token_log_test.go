// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

// The warning comes exactly with the tokens the server itself takes for invalid.
func TestIssuedTokenLongerThanAccepted(t *testing.T) {
	for name, tc := range map[string]struct {
		limit    int
		accepted bool
	}{
		"default limit": {51200, false},
		"raised limit":  {100000, true},
	} {
		t.Run(name, func(t *testing.T) {
			log := &recordedLog{}
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(log))
				s.options.InputLengthRestrictions.Jwt = tc.limit
				s.client.Claims = []*models.ClientClaim{{Type: "big", Value: strings.Repeat("x", 45000)}}
				s.resource.ApiSecrets = []*models.Secret{{Value: utils.Sha256("secret"), Type: "SharedSecret"}}
			})
			log.take()
			status, body := post(h, "/connect/token", "grant_type", "client_credentials", "scope", "api.read")
			token, _ := body["access_token"].(string)
			if status != 200 || token == "" {
				t.Fatalf("%d %v", status, body["error"])
			}
			warnings := 0
			for _, record := range atLeast(log.take(), slog.LevelWarn) {
				if record.message == "issued a JWT longer than this server accepts" {
					warnings++
				}
			}
			if want := map[bool]int{true: 0, false: 1}[tc.accepted]; warnings != want {
				t.Errorf("%d warnings, want %d", warnings, want)
			}
			_, body = post(h, "/connect/introspect", "client_id", "orders", "token", token)
			if body["active"] != tc.accepted {
				t.Errorf("active = %v, want %v", body["active"], tc.accepted)
			}
		})
	}
}
