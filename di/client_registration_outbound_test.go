// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/netguard"
)

func TestClientRegistrationOutboundFilteringEnabled(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name                       string
		registration, refuse, high bool
		want                       bool
	}{
		{name: "nothing declared"},
		{name: "profile without registration", high: true},
		{name: "registration alone", registration: true},
		{name: "registration and switch", registration: true, refuse: true, want: true},
		{name: "registration and profile", registration: true, high: true, want: true},
		{name: "everything", registration: true, refuse: true, high: true, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := NewServerConfig()
			if tc.registration {
				cfg.EnableClientRegistration((&recordingFactory{}).build)
			}
			if tc.refuse {
				cfg.RefuseClientRegistrationPrivateNetworkUris()
			}
			if tc.high {
				cfg.EnableHighSecurityProfile()
			}
			if got := cfg.ClientRegistrationOutboundFilteringEnabled(); got != tc.want {
				t.Fatalf("ClientRegistrationOutboundFilteringEnabled() = %v, want %v", got, tc.want)
			}
			cfg.EnablePrivateKeyJwt(clientassertion.Options{})
			if got := cfg.PrivateKeyJwtOptions().RefusePrivateNetworkAddresses; got != tc.want {
				t.Fatalf("PrivateKeyJwtOptions().RefusePrivateNetworkAddresses = %v, want %v", got, tc.want)
			}
			transport := cfg.BackChannelLogoutHttpClient().Transport
			if tc.want && transport == nil {
				t.Fatal("the default back-channel logout client is not filtered")
			}
			if !tc.want && transport != nil {
				t.Fatalf("the default back-channel logout client has transport %T", transport)
			}
		})
	}
	var absent *ServerConfig
	if absent.ClientRegistrationOutboundFilteringEnabled() {
		t.Fatal("a nil configuration reports filtering enabled")
	}
}

func TestRefuseClientRegistrationPrivateNetworkUrisAfterFreezePanics(t *testing.T) {
	t.Parallel()
	cfg := NewServerConfig()
	cfg.AllowInMemoryFallback()
	cfg.Freeze()
	text := panicText(t, cfg.RefuseClientRegistrationPrivateNetworkUris)
	if !strings.Contains(text, "after Freeze") {
		t.Fatalf("panic %q does not name Freeze", text)
	}
}

func TestPrivateKeyJwtOptionsKeepTheHostField(t *testing.T) {
	t.Parallel()
	cfg := NewServerConfig()
	cfg.EnablePrivateKeyJwt(clientassertion.Options{RefusePrivateNetworkAddresses: true})
	if !cfg.PrivateKeyJwtOptions().RefusePrivateNetworkAddresses {
		t.Fatal("the declared field was dropped")
	}
}

func TestFilteredBackChannelLogoutClient(t *testing.T) {
	t.Parallel()
	cfg := NewServerConfig()
	cfg.EnableClientRegistration((&recordingFactory{}).build)
	cfg.RefuseClientRegistrationPrivateNetworkUris()

	client := cfg.BackChannelLogoutHttpClient()
	if client.Timeout != 5*time.Second || client.CheckRedirect == nil {
		t.Fatalf("the default client lost its timeout or redirect policy: %+v", client)
	}
	if cfg.BackChannelLogoutHttpClient().Transport != client.Transport {
		t.Fatal("each default client got its own transport")
	}
	if transport, ok := client.Transport.(*http.Transport); !ok || transport.Proxy != nil {
		t.Fatalf("transport = %#v, want an http.Transport without a proxy", client.Transport)
	}

	var reached atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.PostForm("http://localhost:"+port+"/bcl", url.Values{"logout_token": {"token"}})
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("the post reached a loopback address")
	}
	if !errors.Is(err, netguard.ErrRefusedAddress) {
		t.Fatalf("error = %v, want ErrRefusedAddress", err)
	}
	if got := reached.Load(); got != 0 {
		t.Fatalf("the server was reached %d times", got)
	}
}

func TestFilteredBackChannelLogoutKeepsTheHostClient(t *testing.T) {
	t.Parallel()
	host := &http.Client{Timeout: time.Second}
	cfg := NewServerConfig()
	cfg.EnableClientRegistration((&recordingFactory{}).build)
	cfg.RefuseClientRegistrationPrivateNetworkUris()
	cfg.EnableHighSecurityProfile()
	cfg.SetBackChannelLogoutHttpClient(host)
	if cfg.BackChannelLogoutHttpClient() != host || host.Transport != nil {
		t.Fatal("the host client was not returned as it is")
	}
}
