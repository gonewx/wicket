// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type hostHintUsers struct{}

func (hostHintUsers) Validate(context.Context, *validators_models.BackchannelAuthenticationUserValidationContext) error {
	return nil
}

func clientWithGrant(t *testing.T, id, grantType string) *storage_models.Client {
	t.Helper()
	client := storage_models.NewClient()
	client.ClientId = id
	if err := client.SetAllowedGrantTypes([]string{grantType}); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestLoginHintIsNoSubjectByDefault(t *testing.T) {
	t.Parallel()

	if NewServerConfig().LoginHintAsSubjectAllowed() || (*ServerConfig)(nil).LoginHintAsSubjectAllowed() {
		t.Fatal("allowed without a declaration")
	}
	config := NewServerConfig()
	config.AllowLoginHintAsSubject()
	if !config.LoginHintAsSubjectAllowed() {
		t.Fatal("the declaration is not reported")
	}
}

func TestFreezeWarnsAboutCibaHints(t *testing.T) {
	t.Parallel()

	const (
		byDefault  = "CIBA requests are accepted with an id_token_hint only"
		transition = "the login_hint of a CIBA request is taken for the user"
		noEffect   = "AllowLoginHintAsSubject has no effect"
	)
	ciba := func(t *testing.T) *storage_models.Client {
		return clientWithGrant(t, "ciba-client", wicket.GrantTypeBackchannelAuthentication)
	}
	for name, tc := range map[string]struct {
		clients   func(*testing.T) *storage_models.Client
		configure func(*ServerConfig, *config_options.WicketOptions)
		// want is the text of the only warning; empty means none.
		want string
	}{
		"client that may use CIBA": {clients: ciba, want: byDefault},
		"no such client": {clients: func(t *testing.T) *storage_models.Client {
			return clientWithGrant(t, "machine", wicket.GrantTypeClientCredentials)
		}},
		"no client": {},
		"endpoint off": {clients: ciba, configure: func(_ *ServerConfig, options *config_options.WicketOptions) {
			options.Endpoints.EnableBackchannelAuthenticationEndpoint = false
		}},
		"host validator": {clients: ciba, configure: func(config *ServerConfig, _ *config_options.WicketOptions) {
			config.SetBackchannelAuthenticationUserValidator(hostHintUsers{})
		}},
		"declared": {clients: ciba, want: transition, configure: func(config *ServerConfig, _ *config_options.WicketOptions) {
			config.AllowLoginHintAsSubject()
			config.AllowLoginHintAsSubject()
		}},
		"declared without a client": {want: transition, configure: func(config *ServerConfig, _ *config_options.WicketOptions) {
			config.AllowLoginHintAsSubject()
		}},
		"declared beside a host validator": {clients: ciba, want: noEffect, configure: func(config *ServerConfig, _ *config_options.WicketOptions) {
			config.AllowLoginHintAsSubject()
			config.SetBackchannelAuthenticationUserValidator(hostHintUsers{})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, config := newAssertionRoot(t)
			logger, out := bufferLogger(slog.LevelDebug)
			config.SetLogger(logger)
			if tc.clients != nil {
				config.SetClients([]*storage_models.Client{tc.clients(t), tc.clients(t)})
			}
			if tc.configure != nil {
				tc.configure(config, godi.GetRequired[*config_options.WicketOptions](root))
			}
			config.Freeze()

			var warnings []string
			for line := range strings.Lines(out.String()) {
				if strings.Contains(line, byDefault) || strings.Contains(line, "AllowLoginHintAsSubject") {
					warnings = append(warnings, line)
				}
			}
			if tc.want == "" {
				if len(warnings) != 0 {
					t.Fatalf("warnings %v, want none", warnings)
				}
				return
			}
			if len(warnings) != 1 {
				t.Fatalf("%d warnings, want 1: %v", len(warnings), warnings)
			}
			for _, part := range []string{"level=WARN", tc.want, "SetBackchannelAuthenticationUserValidator"} {
				if !strings.Contains(warnings[0], part) {
					t.Errorf("warning %q lacks %q", warnings[0], part)
				}
			}
		})
	}
}

func TestRootResolvesTheUserValidator(t *testing.T) {
	t.Parallel()

	for name, own := range map[string]bool{"default": false, "host": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root, config := newAssertionRoot(t)
			if own {
				config.SetBackchannelAuthenticationUserValidator(hostHintUsers{})
			}
			config.Freeze()
			scope := root.CreateScope()
			t.Cleanup(func() { _ = scope.Close() })
			for _, provider := range []godi.Provider{root, scope} {
				resolved := godi.GetRequired[validators.BackchannelAuthenticationUserValidator](provider)
				_, isDefault := resolved.(*validators_impl.BackchannelAuthenticationUserValidator)
				if isDefault == own {
					t.Errorf("%T resolves %T", provider, resolved)
				}
			}
		})
	}
}
