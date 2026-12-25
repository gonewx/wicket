// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package privatekeyjwt

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientcert"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// logBuffer collects the log of a server.
type logBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

// take returns what was logged since the last call.
func (b *logBuffer) take() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.buffer.Reset()
	return b.buffer.String()
}

func (b *logBuffer) attach(p *integration_common.WicketPipeline) {
	p.Root.ServerConfig().SetLogger(slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})))
}

// requireRejection fails unless the log holds exactly one rejected assertion
// with the given reason, as a warning, and nothing of the assertion. The
// issuer of the request is logged only when it is not listed.
func requireRejection(t *testing.T, name, logs, reason, issuer, assertion string) {
	t.Helper()
	var reasons []string
	for line := range strings.Lines(logs) {
		var record struct{ Level, Msg, Reason, Issuer string }
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if record.Msg == "client assertion rejected" {
			reasons = append(reasons, record.Level+" "+record.Reason)
			if reason != "issuer_not_listed" {
				issuer = ""
			}
			if record.Issuer != issuer {
				t.Fatalf("%s: logged issuer %q, want %q", name, record.Issuer, issuer)
			}
		}
	}
	if len(reasons) != 1 || reasons[0] != "WARN "+reason {
		t.Fatalf("%s: rejections %v, want one warning with reason %s: %s", name, reasons, reason, logs)
	}
	for _, segment := range strings.Split(assertion, ".") {
		if strings.Contains(logs, segment) {
			t.Fatalf("%s: the log holds a part of the assertion: %s", name, logs)
		}
	}
}

// assertionFor signs a valid assertion of id for the given audience.
func (s *scene) assertionFor(id string, audience any) string {
	claims := s.claims(id)
	claims["aud"] = audience
	return s.key.sign(s.t, claims)
}

func enablePushedAuthorization(p *integration_common.WicketPipeline) {
	cfg := p.Root.ServerConfig()
	cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	cfg.SetPushedAuthorizationDataProtectionProvider(integration_common.NewPushedAuthorizationProtection())
	cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
}

// authenticatedEndpoints are the endpoints that accept assertions, with a
// request to each. The requests need not be complete: the credentials are
// judged first.
var authenticatedEndpoints = map[string]struct {
	path      string
	principal string
	values    url.Values
}{
	"token":                      {integration_common.TokenEndpoint, assertionClientId, tokenRequest()},
	"revocation":                 {integration_common.RevocationEndpoint, assertionClientId, url.Values{"token": {"unknown-token"}}},
	"introspection":              {integration_common.IntrospectionEndpoint, apiName, url.Values{"token": {"unknown-token"}}},
	"pushed authorization":       {"/" + wicket.ProtocolRoutePathsPushedAuthorization, assertionClientId, url.Values{"response_type": {"code"}}},
	"backchannel authentication": {integration_common.BackchannelAuthenticationEndpoint, assertionClientId, url.Values{"scope": {"openid"}}},
	"device authorization":       {integration_common.DeviceAuthorization, assertionClientId, url.Values{"scope": {scopeName}}},
}

func TestAssertionForAnotherServerIsRefused(t *testing.T) {
	const own, other = "http://own.example", "http://other.example"
	for name, tc := range map[string]struct {
		issuerUri string
		options   clientassertion.Options
		reason    string
	}{
		"fixed issuer":   {own, clientassertion.Options{}, "audience"},
		"listed issuers": {"", clientassertion.Options{Issuers: []string{own}}, "issuer_not_listed"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &logBuffer{}
			registry := &countingRegistry{Registry: replay.NewMemoryRegistry()}
			s := newScene(t, sceneOptions{enable: true, registry: registry, issuerUri: tc.issuerUri, options: tc.options,
				configure: func(p *integration_common.WicketPipeline) {
					logs.attach(p)
					enablePushedAuthorization(p)
				}})
			for endpoint, e := range authenticatedEndpoints {
				before := registry.registers.Load()
				logs.take()
				foreign := s.assertionFor(e.principal, other)
				r := s.postWith(e.path, withAssertion(foreign, e.values), "other.example", nil)
				mustBeInvalidClient(t, endpoint, r)
				if got := registry.registers.Load(); got != before {
					t.Fatalf("%s: the refused assertion was registered", endpoint)
				}
				requireRejection(t, endpoint, logs.take(), tc.reason, other, foreign)

				accepted := s.postWith(e.path, withAssertion(s.assertionFor(e.principal, own), e.values), "own.example", nil)
				if accepted.status == http.StatusUnauthorized || accepted.field("error") == "invalid_client" {
					t.Fatalf("%s: status %d body %s, want the own assertion accepted", endpoint, accepted.status, accepted.body)
				}
				if got := registry.registers.Load(); got != before+1 {
					t.Fatalf("%s: %d registrations for the own assertion, want 1", endpoint, got-before)
				}
			}
		})
	}
}

func TestAssertionAudienceFollowsTheListedIssuer(t *testing.T) {
	const one, two = "http://one.example", "http://two.example"
	logs := &logBuffer{}
	s := newScene(t, sceneOptions{enable: true, registry: replay.NewMemoryRegistry(),
		options: clientassertion.Options{Issuers: []string{one, two}},
		configure: func(p *integration_common.WicketPipeline) {
			logs.attach(p)
			godi.GetRequired[*config_options.WicketOptions](p.Root).TrustedProxy = &config_options.TrustedProxyOptions{
				Networks: []string{"127.0.0.0/8", "::1/128"},
				Headers:  config_options.TrustedProxyHeaderXForwardedHost,
			}
		}})
	forwarded := func(host string) http.Header { return http.Header{"X-Forwarded-Host": {host}} }
	for _, tc := range []struct {
		name      string
		host      string
		forwarded string
		audience  any
		reason    string
	}{
		{name: "first host", host: "one.example", audience: one},
		{name: "second host", host: "two.example", audience: two},
		{name: "single element array", host: "two.example", audience: []string{two}},
		{name: "forwarded listed host", host: "internal", forwarded: "one.example", audience: one},
		{name: "assertion for the second host at the first", host: "one.example", audience: two, reason: "audience"},
		{name: "assertion for the first host at the second", host: "two.example", audience: one, reason: "audience"},
		{name: "both in an array", host: "one.example", audience: []string{one, two}, reason: "audience"},
		{name: "forwarded host decides", host: "one.example", forwarded: "two.example", audience: one, reason: "audience"},
		{name: "host not listed", host: "three.example", audience: "http://three.example", reason: "issuer_not_listed"},
		{name: "host not listed, listed audience", host: "three.example", audience: one, reason: "issuer_not_listed"},
		{name: "forwarded host not listed", host: "one.example", forwarded: "three.example", audience: "http://three.example", reason: "issuer_not_listed"},
		{name: "host in capitals", host: "ONE.example", audience: one, reason: "issuer_not_listed"},
		{name: "host with the default port", host: "one.example:80", audience: one, reason: "issuer_not_listed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var header http.Header
			if tc.forwarded != "" {
				header = forwarded(tc.forwarded)
			}
			assertion := s.assertionFor(assertionClientId, tc.audience)
			logs.take()
			r := s.postWith(integration_common.TokenEndpoint, withAssertion(assertion, tokenRequest()), tc.host, header)
			if tc.reason == "" {
				if r.status != http.StatusOK || r.field("access_token") == "" {
					t.Fatalf("status %d body %s, want a token", r.status, r.body)
				}
				return
			}
			mustBeInvalidClient(t, tc.name, r)
			host := tc.host
			if tc.forwarded != "" {
				host = tc.forwarded
			}
			requireRejection(t, tc.name, logs.take(), tc.reason, "http://"+host, assertion)
		})
	}
}

func TestAssertionAtTheMutualTlsHost(t *testing.T) {
	const main, mutualTls = "http://as.example", "http://mtls.as.example"
	enableMutualTls := func(p *integration_common.WicketPipeline) {
		p.Root.ServerConfig().EnableClientCertificateAuthentication(clientcert.Options{})
		options := godi.GetRequired[*config_options.WicketOptions](p.Root)
		options.MutualTls.Enabled = true
		options.MutualTls.DomainName = "mtls.as.example"
	}
	send := func(s *scene, audience string) reply {
		return s.postWith(integration_common.TokenEndpoint, withAssertion(s.assertionFor(assertionClientId, audience), tokenRequest()), "mtls.as.example", nil)
	}

	fixed := newScene(t, sceneOptions{enable: true, registry: replay.NewMemoryRegistry(), issuerUri: main, configure: enableMutualTls})
	if r := send(fixed, main); r.status != http.StatusOK || r.field("access_token") == "" {
		t.Fatalf("fixed issuer: status %d body %s, want a token", r.status, r.body)
	}

	listed := newScene(t, sceneOptions{enable: true, registry: replay.NewMemoryRegistry(), configure: enableMutualTls,
		options: clientassertion.Options{Issuers: []string{main, mutualTls}}})
	mustBeInvalidClient(t, "listed issuers", send(listed, main))
}
