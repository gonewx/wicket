// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestDecisionsNotifiedDeclaration(t *testing.T) {
	t.Parallel()

	if NewServerConfig().BackchannelAuthenticationDecisionsNotified() || (*ServerConfig)(nil).BackchannelAuthenticationDecisionsNotified() {
		t.Fatal("declared without a declaration")
	}
	config := NewServerConfig()
	config.DeclareBackchannelAuthenticationDecisionsNotified()
	if !config.BackchannelAuthenticationDecisionsNotified() {
		t.Fatal("the declaration is not reported")
	}
}

func TestFreezeWarnsAboutDeliveryModes(t *testing.T) {
	t.Parallel()

	const (
		noMode      = "every CIBA request is refused"
		unsupported = "unsupported CIBA delivery modes"
		endpoint    = "ClientNotificationEndpoint"
		undeclared  = "DeclareBackchannelAuthenticationDecisionsNotified"
	)
	pingClient := func(t *testing.T, id, notificationEndpoint string) *storage_models.Client {
		client := clientWithGrant(t, id, wicket.GrantTypeBackchannelAuthentication)
		client.BackchannelTokenDeliveryMode = wicket.BackchannelTokenDeliveryModesPing
		client.ClientNotificationEndpoint = notificationEndpoint
		return client
	}
	declare := (*ServerConfig).DeclareBackchannelAuthenticationDecisionsNotified
	for name, tc := range map[string]struct {
		modes       []string
		endpointOff bool
		configure   func(*ServerConfig)
		clients     func(*testing.T) []*storage_models.Client
		// want holds a text of each expected warning with what it names.
		want map[string][]string
	}{
		"default": {modes: []string{"poll"}},
		"default with a ping client": {modes: []string{"poll"}, clients: func(t *testing.T) []*storage_models.Client {
			return []*storage_models.Client{pingClient(t, "unusable", "")}
		}},
		"endpoint off":           {modes: []string{"push"}, endpointOff: true},
		"endpoint off with ping": {modes: []string{"ping"}, endpointOff: true},
		"no mode":                {modes: nil, want: map[string][]string{noMode: nil}},
		"push only":              {modes: []string{"push"}, want: map[string][]string{noMode: nil, unsupported: {"push"}}},
		"poll and unsupported":   {modes: []string{"poll", "push", "pong", "push"}, want: map[string][]string{unsupported: {"push", "pong"}}},
		"ping undeclared":        {modes: []string{"poll", "ping"}, want: map[string][]string{undeclared: {"BackchannelAuthenticationDecisionService", "Notify"}}},
		"ping declared":          {modes: []string{"poll", "ping"}, configure: declare},
		"declared without ping":  {modes: []string{"poll"}, configure: declare},
		"unusable endpoints": {modes: []string{"ping"}, configure: declare, clients: func(t *testing.T) []*storage_models.Client {
			machine := pingClient(t, "machine", "")
			if err := machine.SetAllowedGrantTypes([]string{wicket.GrantTypeClientCredentials}); err != nil {
				t.Fatal(err)
			}
			poll := clientWithGrant(t, "poller", wicket.GrantTypeBackchannelAuthentication)
			return []*storage_models.Client{
				pingClient(t, "empty", ""), pingClient(t, "plain", "http://client.example/ping"),
				pingClient(t, "usable", "https://client.example/ping"), machine, poll,
			}
		}, want: map[string][]string{endpoint: {"empty", "plain"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, config := newAssertionRoot(t)
			logger, out := bufferLogger(slog.LevelDebug)
			config.SetLogger(logger)
			options := godi.GetRequired[*config_options.WicketOptions](root)
			options.BackchannelAuthentication.AllowedDeliveryModes = tc.modes
			options.Endpoints.EnableBackchannelAuthenticationEndpoint = !tc.endpointOff
			if tc.clients != nil {
				config.SetClients(tc.clients(t))
			}
			if tc.configure != nil {
				tc.configure(config)
			}
			config.Freeze()

			for _, text := range []string{noMode, unsupported, endpoint, undeclared} {
				var lines []string
				for line := range strings.Lines(out.String()) {
					if strings.Contains(line, text) {
						lines = append(lines, line)
					}
				}
				parts, wanted := tc.want[text]
				if !wanted {
					if len(lines) != 0 {
						t.Errorf("unexpected warnings %v", lines)
					}
					continue
				}
				if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") {
					t.Errorf("%q: records %v, want one warning", text, lines)
					continue
				}
				for _, part := range parts {
					if !strings.Contains(lines[0], part) {
						t.Errorf("warning %q lacks %q", lines[0], part)
					}
				}
				for _, other := range []string{"usable", "machine", "poller"} {
					if strings.Contains(lines[0], other) {
						t.Errorf("warning %q names %q", lines[0], other)
					}
				}
			}
		})
	}
}
