// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/server"
)

// loginProvider is an identity provider on this machine.
type loginProvider struct {
	*httptest.Server
	mu    sync.Mutex
	forms []url.Values
}

const (
	loginSecret = "provider-client-secret"
	loginToken  = "provider-access-token"
)

func newLoginProvider(t *testing.T) *loginProvider {
	t.Helper()
	p := &loginProvider{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		p.forms = append(p.forms, r.PostForm)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"`+loginToken+`","token_type":"Bearer"}`)
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"provider-user","name":"Provider User"}`)
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

// loginTickets is the cookie handler of the host.
type loginTickets struct {
	mu   sync.Mutex
	last map[string]*claims.ClaimsPrincipal
}

type loginTicketHandler struct {
	tickets *loginTickets
	scheme  *auth.Scheme
}

func (h *loginTicketHandler) Initialize(_ *http.Request, _ http.ResponseWriter, scheme *auth.Scheme) error {
	h.scheme = scheme
	return nil
}
func (h *loginTicketHandler) Authenticate() (*auth.Result, error) {
	h.tickets.mu.Lock()
	defer h.tickets.mu.Unlock()
	return auth.NoResult(), nil
}
func (h *loginTicketHandler) Challenge(*auth.Properties) error { return nil }
func (h *loginTicketHandler) Forbid(*auth.Properties) error    { return nil }
func (h *loginTicketHandler) SignOut(*auth.Properties) error   { return nil }
func (h *loginTicketHandler) SignIn(p *claims.ClaimsPrincipal, _ *auth.Properties) error {
	h.tickets.mu.Lock()
	defer h.tickets.mu.Unlock()
	h.tickets.last[h.scheme.Name] = p
	return nil
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// loginHost is an assembled server with a browser.
type loginHost struct {
	root    *di.Root
	tickets *loginTickets
	logs    *syncBuffer
	server  *httptest.Server
	browser *http.Client
}

// newLoginHost builds the server up to Freeze.
func newLoginHost(t *testing.T, configure func(*di.Root)) *loginHost {
	t.Helper()
	root, err := di.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	h := &loginHost{root: root, tickets: &loginTickets{last: map[string]*claims.ClaimsPrincipal{}}, logs: &syncBuffer{}}
	cfg := root.ServerConfig()
	cfg.SetLogger(slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	cfg.AllowInMemoryFallback()
	o := godi.GetRequired[*config_options.WicketOptions](root)
	o.UserInteraction.LoginUrl, o.UserInteraction.LogoutUrl = "/login", "/logout"
	registry := godi.GetRequired[*authcore.SchemeProvider](root)
	for _, scheme := range []string{wicket.DefaultCookieAuthenticationScheme, wicket.ExternalCookieAuthenticationScheme} {
		cfg.SetAuthenticationHandlerProvider(scheme, func(godi.Provider) auth.Handler { return &loginTicketHandler{tickets: h.tickets} })
		if err := registry.AddScheme(auth.NewScheme(scheme, "ticket")); err != nil {
			t.Fatal(err)
		}
	}
	if configure != nil {
		configure(root)
	}
	return h
}

func (h *loginHost) serve(t *testing.T) {
	t.Helper()
	h.root.ServerConfig().Freeze()
	mux := http.NewServeMux()
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		p := auth.NewProperties()
		target := "/done"
		p.SetRedirectUri(&target)
		if err := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context())).Challenge(r, w, r.URL.Query().Get("scheme"), p); err != nil {
			http.Error(w, err.Error(), 500)
		}
	})
	srv, err := server.DefaultServer(h.root)
	if err != nil {
		t.Fatal(err)
	}
	h.server = httptest.NewTLSServer(srv.UseWicket()(mux))
	t.Cleanup(h.server.Close)
	h.browse()
}

// browse gives the host a new browser.
func (h *loginHost) browse() {
	h.browser = h.server.Client()
	h.browser.Jar, _ = cookiejar.New(nil)
	h.browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	h.browser.Timeout = 10 * time.Second
}

func (h *loginHost) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	r, err := h.browser.Get(h.server.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	b, _ := io.ReadAll(r.Body)
	return r, string(b)
}

// login goes to the provider and back.
func (h *loginHost) login(t *testing.T, scheme, callback string) (*http.Response, *http.Response, string) {
	t.Helper()
	started, body := h.get(t, "/challenge?scheme="+url.QueryEscape(scheme))
	if started.StatusCode != 302 {
		return started, started, body
	}
	at, _ := started.Location()
	finished, body := h.get(t, callback+"?"+url.Values{"code": {"provider-code"}, "state": {at.Query().Get("state")}}.Encode())
	return started, finished, body
}

// loginAlone goes to the provider and back in a new browser. It may run next to
// others.
func (h *loginHost) loginAlone(scheme, callback string) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	browser := *h.browser
	browser.Jar = jar
	visit := func(path string) (*url.URL, error) {
		r, err := browser.Get(h.server.URL + path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = r.Body.Close() }()
		if r.StatusCode != http.StatusFound {
			return nil, fmt.Errorf("%s: %s is answered with status %d", scheme, r.Request.URL.Path, r.StatusCode)
		}
		return r.Location()
	}
	at, err := visit("/challenge?scheme=" + url.QueryEscape(scheme))
	if err != nil {
		return err
	}
	done, err := visit(callback + "?" + url.Values{"code": {"provider-code"}, "state": {at.Query().Get("state")}}.Encode())
	if err != nil {
		return err
	}
	if done.Path != "/done" {
		return fmt.Errorf("%s: the login ends at %s", scheme, done.Path)
	}
	return nil
}
