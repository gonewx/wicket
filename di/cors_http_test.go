// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientregistration"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/server"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
)

const appOrigin = "https://app.example"

type corsStore struct {
	*memory.MemoryClientStore
	calls  atomic.Int32
	closed atomic.Int32
	err    error
	wait   bool
	ended  chan error
}

func (s *corsStore) Close() error { s.closed.Add(1); return nil }

func (s *corsStore) FindClientsByAllowedOrigin(ctx context.Context, origin string) ([]*models.Client, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	if s.wait {
		<-ctx.Done()
		s.ended <- ctx.Err()
		return nil, ctx.Err()
	}
	return s.MemoryClientStore.FindClientsByAllowedOrigin(ctx, origin)
}

func corsClients() []*models.Client {
	make := func(id, origin string, enabled bool) *models.Client {
		c := models.NewClient()
		c.ClientId, c.Enabled = id, enabled
		if err := c.SetAllowedGrantTypes([]string{"client_credentials"}); err != nil {
			panic(err)
		}
		c.ClientSecrets = []*models.Secret{{Value: "x", Type: "SharedSecret"}}
		c.AllowedCorsOrigins = []string{origin}
		return c
	}
	return []*models.Client{make("app", appOrigin, true), make("off", "https://disabled.example", false), make("native", "capacitor://localhost", true)}
}

func corsServer(t *testing.T, configure func(*di.ServerConfig, *config_options.WicketOptions), wrap func(http.Handler) http.Handler) http.Handler {
	t.Helper()
	root, err := di.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	config := root.ServerConfig()
	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.IssuerUri = "https://issuer.example"
	options.UserInteraction.LoginUrl = "/login"
	config.AllowInMemoryFallback()
	configure(config, options)
	config.Freeze()
	srv, err := server.DefaultServer(root)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	handler := srv.UseWicket()(next)
	if wrap != nil {
		handler = wrap(handler)
	}
	return handler
}

func send(h http.Handler, method, path string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://issuer.example"+path, nil)
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func preflight(h http.Handler, path, origin, method string) *httptest.ResponseRecorder {
	return send(h, http.MethodOptions, path, "Origin", origin, "Access-Control-Request-Method", method, "Access-Control-Request-Headers", "authorization")
}

func corsHeaders(h http.Header) []string {
	var found []string
	for name := range h {
		if strings.HasPrefix(name, "Access-Control-") {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found
}

func everything(c *di.ServerConfig, o *config_options.WicketOptions) {
	c.EnableCors()
	c.EnablePushedAuthorizationRequests(pushedauth.Options{})
	protection, err := services_impl.NewAEADDataProtectionProvider(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		panic(err)
	}
	c.SetPushedAuthorizationDataProtectionProvider(protection)
	c.SetPushedAuthorizationRequestStore(memory.NewMemoryPushedAuthorizationRequestStore())
	store := memory.NewMemoryClientRegistrationStore()
	c.SetClientRegistrationStore(store)
	clientregistration.Enable(c, clientregistration.Options{Admission: clientregistration.OpenRegistration(), PublicClientCors: true})
	o.Cors.CorsPaths = append(o.Cors.CorsPaths, wicket.ProtocolRoutePathsClientRegistration, wicket.ProtocolRoutePathsPushedAuthorization, "/connect/DeviceAuthorization")
}

var corsRoutes = []struct{ method, path string }{
	{"GET", "/.well-known/openid-configuration"},
	{"GET", "/.well-known/openid-configuration/jwks"},
	{"GET", "/.well-known/oauth-authorization-server"},
	{"POST", "/connect/token"},
	{"GET", "/connect/userinfo"},
	{"POST", "/connect/userinfo"},
	{"POST", "/connect/revocation"},
}

func TestCorsIsOffByDefault(t *testing.T) {
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) { c.SetClients(corsClients()) }, nil)
	for _, route := range corsRoutes {
		if w := preflight(h, route.path, appOrigin, route.method); w.Code != http.StatusMethodNotAllowed || len(corsHeaders(w.Header())) != 0 {
			t.Errorf("preflight %s: %d %v", route.path, w.Code, w.Header())
		}
		if w := send(h, route.method, route.path, "Origin", appOrigin); len(corsHeaders(w.Header())) != 0 || w.Header().Get("Vary") != "" {
			t.Errorf("%s %s: %d %v", route.method, route.path, w.Code, w.Header())
		}
	}
}

func TestCorsAnswersRegisteredOrigins(t *testing.T) {
	duration := 90 * time.Minute
	h := corsServer(t, func(c *di.ServerConfig, o *config_options.WicketOptions) {
		c.SetClients(corsClients())
		c.EnableCors()
		o.Cors.PreflightCacheDuration = &duration
	}, nil)
	for _, route := range corsRoutes {
		w := preflight(h, route.path, appOrigin, route.method)
		if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != appOrigin ||
			!strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), route.method) ||
			w.Header().Get("Access-Control-Allow-Headers") != "Authorization, Content-Type, DPoP" ||
			w.Header().Get("Access-Control-Max-Age") != "5400" || w.Header().Get("Access-Control-Allow-Credentials") != "" ||
			w.Header().Get("Vary") != "Origin" || w.Body.Len() != 0 {
			t.Errorf("preflight %s: %d %v", route.path, w.Code, w.Header())
		}
		w = send(h, route.method, route.path, "Origin", appOrigin)
		if got := corsHeaders(w.Header()); !slices.Equal(got, []string{"Access-Control-Allow-Origin", "Access-Control-Expose-Headers"}) ||
			w.Header().Get("Access-Control-Expose-Headers") != "DPoP-Nonce, WWW-Authenticate" ||
			w.Header().Get("Access-Control-Allow-Origin") != appOrigin || !slices.Equal(w.Header().Values("Vary"), []string{"Origin"}) {
			t.Errorf("%s %s: %d %v", route.method, route.path, w.Code, w.Header())
		}
		if w := send(h, route.method, route.path); w.Header().Get("Vary") != "Origin" || len(corsHeaders(w.Header())) != 0 {
			t.Errorf("%s %s without Origin: %v", route.method, route.path, w.Header())
		}
	}
	if w := send(h, "OPTIONS", "/connect/token", "Origin", appOrigin); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("OPTIONS that is no preflight: %d", w.Code)
	}
	if w := preflight(h, "/not-served", appOrigin, "GET"); w.Code != http.StatusTeapot || len(corsHeaders(w.Header())) != 0 {
		t.Errorf("path of the host: %d %v", w.Code, w.Header())
	}
	if w := send(h, "GET", "/connect/userinfo", "Origin", "capacitor://localhost"); w.Header().Get("Access-Control-Allow-Origin") != "capacitor://localhost" {
		t.Errorf("origin with another scheme: %v", w.Header())
	}
}

func TestCorsFollowsTheRoutes(t *testing.T) {
	server := func(enabled bool, switchOff func(*config_options.WicketOptions)) http.Handler {
		return corsServer(t, func(c *di.ServerConfig, o *config_options.WicketOptions) {
			c.SetClients(corsClients())
			if enabled {
				c.EnableCors()
				o.Cors.CorsPaths = append(o.Cors.CorsPaths, "/connect/deviceauthorization")
			}
			switchOff(o)
		}, nil)
	}
	all := server(true, func(*config_options.WicketOptions) {})
	if w := preflight(all, "/Connect/TOKEN", appOrigin, "POST"); w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != appOrigin {
		t.Errorf("path in another case: %d %v", w.Code, w.Header())
	}
	// Endpoints that are switched off answer as they do without CORS.
	discoveryOff := func(o *config_options.WicketOptions) { o.Endpoints.EnableDiscoveryEndpoint = false }
	for name, tc := range map[string]struct {
		method, path string
		switchOff    func(*config_options.WicketOptions)
	}{
		"discovery":            {"GET", "/.well-known/openid-configuration", discoveryOff},
		"server metadata":      {"GET", "/.well-known/oauth-authorization-server", discoveryOff},
		"keys":                 {"GET", jwksPath, discoveryOff},
		"key set":              {"GET", jwksPath, func(o *config_options.WicketOptions) { o.Discovery.ShowKeySet = false }},
		"token":                {"POST", "/connect/token", func(o *config_options.WicketOptions) { o.Endpoints.EnableTokenEndpoint = false }},
		"revocation":           {"POST", "/connect/revocation", func(o *config_options.WicketOptions) { o.Endpoints.EnableTokenRevocationEndpoint = false }},
		"userinfo":             {"GET", "/connect/userinfo", func(o *config_options.WicketOptions) { o.Endpoints.EnableUserInfoEndpoint = false }},
		"device authorization": {"POST", "/connect/deviceauthorization", func(o *config_options.WicketOptions) { o.Endpoints.EnableDeviceAuthorizationEndpoint = false }},
	} {
		t.Run(name, func(t *testing.T) {
			if w := preflight(all, tc.path, appOrigin, tc.method); w.Header().Get("Access-Control-Allow-Origin") != appOrigin {
				t.Fatalf("switched on: %d %v", w.Code, w.Header())
			}
			on, off := server(true, tc.switchOff), server(false, tc.switchOff)
			for kind, ask := range map[string]func(http.Handler) *httptest.ResponseRecorder{
				"preflight": func(h http.Handler) *httptest.ResponseRecorder { return preflight(h, tc.path, appOrigin, tc.method) },
				"request": func(h http.Handler) *httptest.ResponseRecorder {
					return send(h, tc.method, tc.path, "Origin", appOrigin)
				},
			} {
				got, want := ask(on), ask(off)
				if got.Code != want.Code || !reflect.DeepEqual(got.Header(), want.Header()) || len(corsHeaders(got.Header())) != 0 {
					t.Errorf("%s: %d %v, want %d %v", kind, got.Code, got.Header(), want.Code, want.Header())
				}
			}
		})
	}
}

func TestCorsRefusesOtherOrigins(t *testing.T) {
	store, _ := memory.NewMemoryClientStore(append(corsClients(), func() *models.Client {
		c := corsClients()[0]
		c.ClientId = "careless"
		c.AllowedCorsOrigins = []string{"null", "*", "https://app.example/", "https://*.example", "https://u@app.example"}
		return c
	}()))
	spy := &corsStore{MemoryClientStore: store}
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) { c.SetClientStore(spy); c.EnableCors() }, nil)
	for origin, looksUp := range map[string]bool{
		"null": false, "*": false, "https://app.example/": false, "https://*.example": false, "https://u@app.example": false,
		"https://app.example?x": false, "app.example": false, "https://": false, "https://" + strings.Repeat("a", 600): false,
		"https://disabled.example": true, "https://unknown.example": true, "http://app.example": true, "https://app.example:8443": true, "https://app.example.evil.test": true,
	} {
		before := spy.calls.Load()
		w := send(h, "POST", "/connect/token", "Origin", origin)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusUnauthorized || len(corsHeaders(w.Header())) != 0 {
			t.Errorf("%q: %d %v", origin, w.Code, w.Header())
		}
		if (spy.calls.Load() != before) != looksUp {
			t.Errorf("%q: store asked = %v", origin, !looksUp)
		}
		if w := preflight(h, "/connect/token", origin, "POST"); w.Code != http.StatusNoContent || len(corsHeaders(w.Header())) != 0 {
			t.Errorf("preflight %q: %d %v", origin, w.Code, w.Header())
		}
	}
	if w := send(h, "GET", "/connect/userinfo", "Origin", appOrigin, "Origin", appOrigin); len(corsHeaders(w.Header())) != 0 {
		t.Errorf("two Origin fields: %v", w.Header())
	}
	before := spy.calls.Load()
	send(h, "POST", "/connect/token")
	if spy.calls.Load() != before {
		t.Error("a request without Origin asks the store")
	}
	if spy.closed.Load() != 0 {
		t.Error("the store was closed")
	}
}

func TestCorsNeverCoversNavigationEndpoints(t *testing.T) {
	h := corsServer(t, everything, nil)
	for _, path := range []string{
		"/connect/authorize", "/connect/authorize/callback", "/connect/endsession", "/connect/endsession/callback", "/connect/checksession",
		"/connect/introspect", "/connect/ciba", "/connect/mtls/token", "/connect/mtls/pushedauthorization",
	} {
		for _, w := range []*httptest.ResponseRecorder{preflight(h, path, appOrigin, "GET"), send(h, "GET", path, "Origin", appOrigin), send(h, "POST", path, "Origin", appOrigin)} {
			if len(corsHeaders(w.Header())) != 0 {
				t.Errorf("%s: %v", path, w.Header())
			}
		}
	}
	for _, path := range []string{"/connect/authorize", "connect/authorize/callback", "/connect/endsession", "/connect/checksession", "/connect/introspect", "/connect/ciba", "/connect/mtls/token", "/other", "", "*"} {
		t.Run("listed "+path, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("Freeze accepts it")
				}
			}()
			corsServer(t, func(c *di.ServerConfig, o *config_options.WicketOptions) {
				c.EnableCors()
				o.Cors.CorsPaths = append(o.Cors.CorsPaths, path)
			}, nil)
		})
	}
}

func TestCorsForRegisteredClients(t *testing.T) {
	h := corsServer(t, everything, nil)
	r := httptest.NewRequest("POST", "https://issuer.example/connect/register", strings.NewReader(`{"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"none","grant_types":["authorization_code"],"response_types":["code"]}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, r); w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	for path, method := range map[string]string{"/connect/register": "PUT", "/connect/pushedauthorization": "POST", "/connect/deviceauthorization": "POST", "/connect/token": "POST"} {
		if w := preflight(h, path, appOrigin, method); w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != appOrigin || !strings.Contains(w.Header().Get("Access-Control-Allow-Methods"), method) {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
	}
}

func TestCorsBehindALayerOfTheHost(t *testing.T) {
	layer := func(origin string, answersPreflight bool) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				if answersPreflight && r.Method == "OPTIONS" {
					w.WriteHeader(http.StatusOK)
					return
				}
				next.ServeHTTP(w, r)
			})
		}
	}
	for _, answers := range []bool{true, false} {
		h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) { c.SetClients(corsClients()); c.EnableCors() }, layer("https://host-decided.example", answers))
		for _, w := range []*httptest.ResponseRecorder{preflight(h, "/connect/token", appOrigin, "POST"), send(h, "GET", "/.well-known/openid-configuration", "Origin", appOrigin)} {
			if w.Code != 200 && w.Code != 204 || !slices.Equal(w.Header().Values("Access-Control-Allow-Origin"), []string{"https://host-decided.example"}) || !slices.Equal(w.Header().Values("Vary"), []string{"Origin"}) {
				t.Errorf("answers=%v: %d %v", answers, w.Code, w.Header())
			}
		}
	}
}

func TestCorsWhenTheStoreFails(t *testing.T) {
	store, _ := memory.NewMemoryClientStore(corsClients())
	logs := &bytes.Buffer{}
	spy := &corsStore{MemoryClientStore: store, err: errors.New("down")}
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
		c.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
		c.SetClientStore(spy)
		c.EnableCors()
	}, nil)
	if w := send(h, "GET", "/.well-known/openid-configuration", "Origin", appOrigin); w.Code != 200 || len(corsHeaders(w.Header())) != 0 || w.Header().Get("Vary") != "Origin" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if !strings.Contains(logs.String(), "client origin lookup failed") {
		t.Errorf("logs: %s", logs)
	}

	logs.Reset()
	spy.err, spy.wait, spy.ended = nil, true, make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://issuer.example/connect/userinfo", nil).WithContext(ctx))
	r := httptest.NewRequest("GET", "https://issuer.example/connect/userinfo", nil).WithContext(ctx)
	r.Header.Set("Origin", appOrigin)
	h.ServeHTTP(httptest.NewRecorder(), r)
	select {
	case err := <-spy.ended:
		if err == nil {
			t.Error("the lookup does not end with the request")
		}
	default:
		t.Error("the store was not asked")
	}
	if strings.Contains(logs.String(), "client origin lookup failed") {
		t.Errorf("the end of a request is logged: %s", logs)
	}
}

func TestCorsConcurrentOrigins(t *testing.T) {
	h := corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) { c.SetClients(corsClients()); c.EnableCors() }, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			origin, want := appOrigin, appOrigin
			if i%2 == 1 {
				origin, want = "https://unknown.example", ""
			}
			r, _ := http.NewRequest("GET", srv.URL+"/.well-known/openid-configuration", nil)
			r.Header.Set("Origin", origin)
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = res.Body.Close() }()
			if _, err := io.Copy(io.Discard, res.Body); err != nil {
				t.Error(err)
			}
			if got := res.Header.Get("Access-Control-Allow-Origin"); got != want {
				t.Errorf("%s: %q", origin, got)
			}
		})
	}
	wg.Wait()
}

func TestCorsConfiguration(t *testing.T) {
	negative := -time.Second
	for name, change := range map[string]func(*config_options.WicketOptions){
		"no paths":          func(o *config_options.WicketOptions) { o.Cors.CorsPaths = nil },
		"negative duration": func(o *config_options.WicketOptions) { o.Cors.PreflightCacheDuration = &negative },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("Freeze accepts it")
				}
			}()
			corsServer(t, func(c *di.ServerConfig, o *config_options.WicketOptions) { c.EnableCors(); change(o) }, nil)
		})
	}

	for _, enabled := range []bool{true, false} {
		logs := &bytes.Buffer{}
		corsServer(t, func(c *di.ServerConfig, _ *config_options.WicketOptions) {
			c.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
			clients := corsClients()
			clients[0].AllowedCorsOrigins = append(clients[0].AllowedCorsOrigins, "https://app.example/", "https://APP.example", "https://app.example:443", "http://localhost:3000")
			c.SetClients(clients)
			if enabled {
				c.EnableCors()
			}
		}, nil)
		if got, want := strings.Count(logs.String(), "AllowedCorsOrigins holds a value no browser sends"), map[bool]int{true: 3}[enabled]; got != want {
			t.Errorf("enabled=%v: %d warnings, want %d: %s", enabled, got, want, logs)
		}
		if got, want := strings.Count(logs.String(), "has no effect in the server while CORS is off"), map[bool]int{false: 1}[enabled]; got != want {
			t.Errorf("enabled=%v: %d notes, want %d", enabled, got, want)
		}
	}
}
