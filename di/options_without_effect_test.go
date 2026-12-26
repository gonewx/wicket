// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket/storage/models"
)

func startupLog(t *testing.T, change func(*setup)) string {
	t.Helper()
	logs := &bytes.Buffer{}
	tokenServer(t, func(s *setup) { s.config.SetLogger(slog.New(slog.NewTextHandler(logs, nil))); change(s) })
	return logs.String()
}

func TestClientClaimsAreReportedAtStartup(t *testing.T) {
	const added, noPrefix = "level=INFO msg=\"Client.Claims is set", "level=WARN msg=\"AlwaysSendClientClaims has no effect"
	set := func(prefix string, always bool) func(*setup) {
		return func(s *setup) {
			s.client.Claims = []*models.ClientClaim{nil, {Type: "tier", Value: "sekrit"}, {Type: "id", Value: "sekrit"}}
			s.client.ClientClaimsPrefix, s.client.AlwaysSendClientClaims = prefix, always
		}
	}
	for name, tc := range map[string]struct {
		change       func(*setup)
		info, warned int
		contains     string
	}{
		"none":              {func(*setup) {}, 0, 0, ""},
		"prefix":            {set("client_", true), 1, 0, "claims=[client_tier] leftOut=[client_id] tokensOfUsers=true"},
		"no prefix":         {set("", false), 1, 0, "claims=\"[tier id]\" leftOut=[] tokensOfUsers=false"},
		"no prefix, always": {set("", true), 1, 1, "tokensOfUsers=false"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := startupLog(t, tc.change)
			if got := strings.Count(logs, "level=WARN msg=\"these API scopes"); got != 1 {
				t.Errorf("%d warnings about the audience", got)
			}
			if strings.Count(logs, added) != tc.info || strings.Count(logs, noPrefix) != tc.warned || !strings.Contains(logs, tc.contains) || strings.Contains(logs, "sekrit") {
				t.Error(logs)
			}
		})
	}
}

func TestTokensWithoutAudienceAreReportedAtStartup(t *testing.T) {
	const text = "belong to no API resource"
	for name, tc := range map[string]struct {
		change func(*setup)
		want   string
	}{
		"a scope without a resource": {func(*setup) {}, "scopes=[loose]"},
		"with a static audience":     {func(s *setup) { s.options.EmitStaticAudienceClaim = true }, ""},
		"no client may request it":   {func(s *setup) { s.client.AllowedScopes = []string{"openid", "api.read"} }, ""},
		"the client is disabled":     {func(s *setup) { s.client.Enabled = false }, ""},
		"every scope has a resource": {func(s *setup) { s.resource.Scopes = append(s.resource.Scopes, "loose") }, ""},
		"the resource is disabled":   {func(s *setup) { s.resource.Enabled = false }, "scopes=\"[api.read loose]\""},
	} {
		t.Run(name, func(t *testing.T) {
			logs := startupLog(t, tc.change)
			if got := strings.Count(logs, text); got > 1 || (got == 1) != (tc.want != "") || !strings.Contains(logs, tc.want) {
				t.Error(logs)
			}
		})
	}
}

// The clients of a store of the host are not known at startup, so nothing is
// said about them, and any scope may be requested.
func TestStartupWithAClientStoreOfTheHost(t *testing.T) {
	logs := startupLog(t, func(s *setup) {
		s.client.Claims, s.client.AlwaysSendClientClaims, s.client.ClientClaimsPrefix = []*models.ClientClaim{{Type: "tier", Value: "gold"}}, true, ""
		s.client.PairWiseSubjectSalt, s.client.BackchannelUserCodeParameter = "salt", true
		s.client.AllowedScopes = []string{"openid"}
		s.config.SetClientStore(&changingClient{client: s.client})
	})
	for _, text := range []string{"Client.Claims", "AlwaysSendClientClaims", "PairWiseSubjectSalt", "BackchannelUserCodeParameter"} {
		if strings.Contains(logs, text) {
			t.Errorf("%s is reported: %s", text, logs)
		}
	}
	if !strings.Contains(logs, "scopes=[loose]") {
		t.Errorf("the scope without a resource is not reported: %s", logs)
	}
}

func TestSecuritySettingsWithoutEffectAreReported(t *testing.T) {
	yes, no := true, false
	const prefix = "a security setting that has no effect is set"
	for name, tc := range map[string]struct {
		change func(*setup)
		want   string
	}{
		"nothing":             {func(*setup) {}, ""},
		"cookie domain":       {func(s *setup) { s.options.Authentication.CheckSessionCookieDomain = ".example" }, "option=WicketOptions.Authentication.CheckSessionCookieDomain"},
		"coordinate":          {func(s *setup) { s.options.Authentication.CoordinateClientLifetimesWithUserSession = true }, "option=WicketOptions.Authentication.CoordinateClientLifetimesWithUserSession"},
		"tenant":              {func(s *setup) { s.options.ValidateTenantOnAuthorization = true }, "option=WicketOptions.ValidateTenantOnAuthorization"},
		"ciba switch":         {func(s *setup) { s.options.BackchannelAuthentication.Enabled = false }, "option=WicketOptions.BackchannelAuthentication.Enabled"},
		"client coordinate":   {func(s *setup) { s.client.CoordinateLifetimeWithUserSession = &yes }, "option=Client.CoordinateLifetimeWithUserSession"},
		"client opts out":     {func(s *setup) { s.client.CoordinateLifetimeWithUserSession = &no }, ""},
		"salt":                {func(s *setup) { s.client.PairWiseSubjectSalt = "sekrit-value" }, "option=Client.PairWiseSubjectSalt"},
		"unchecked user code": {func(s *setup) { s.options.BackchannelAuthentication.UserCodeParameterSupported = true }, "nothing checks it"},
		"client user code":    {func(s *setup) { s.client.BackchannelUserCodeParameter = true }, "Client.BackchannelUserCodeParameter is set"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			tokenServer(t, func(s *setup) { s.config.SetLogger(slog.New(slog.NewTextHandler(logs, nil))); tc.change(s) })
			reported := 0
			for _, text := range []string{prefix, "nothing checks it", "Client.BackchannelUserCodeParameter is set"} {
				reported += strings.Count(logs.String(), text)
			}
			if tc.want == "" && reported != 0 || tc.want != "" && (reported != 1 || !strings.Contains(logs.String(), tc.want)) || strings.Contains(logs.String(), "sekrit") {
				t.Errorf("%d reported: %s", reported, logs)
			}
		})
	}
}
