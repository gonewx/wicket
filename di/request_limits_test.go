// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientcert"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/server"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const formType = "application/x-www-form-urlencoded"

// formHost serves the endpoints that read forms over real connections. Other
// paths belong to the page of the host, which answers with the size it read.
type formHost struct {
	t   *testing.T
	url string
	log *lockedBuffer
	// clients are the HTTP clients by protocol.
	clients map[string]*http.Client
}

func newFormHost(t *testing.T, configure func(*ServerConfig, *config_options.WicketOptions), front ...func(http.Handler) http.Handler) *formHost {
	t.Helper()
	root, cfg := nilHost(t, true)
	out := &lockedBuffer{}
	cfg.SetLogger(slog.New(slog.NewTextHandler(out, nil)))
	usePushedAuthorization(root, cfg)
	cfg.EnableClientCertificateAuthentication(clientcert.Options{})
	browser := storage_models.NewClient()
	browser.ClientId, browser.RequireClientSecret = "browser", false
	browser.AllowedCorsOrigins, browser.RedirectUris = []string{"https://app.example"}, []string{"https://app.example/cb"}
	browser.AllowedScopes = []string{"api"}
	if err := browser.SetAllowedGrantTypes(wicket.GrantTypesCode); err != nil {
		t.Fatal(err)
	}
	cfg.SetClients(append(cfg.Clients(), browser))
	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.MutualTls.Enabled = true
	if configure != nil {
		configure(cfg, options)
	}
	cfg.Freeze()
	srv, err := server.DefaultServer(root)
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.UseWicket()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprint(w, n)
	}))
	for _, layer := range front {
		handler = layer(handler)
	}
	host := httptest.NewUnstartedServer(handler)
	host.EnableHTTP2 = true
	host.StartTLS()
	t.Cleanup(host.Close)
	h := &formHost{t: t, url: host.URL, log: out, clients: map[string]*http.Client{"HTTP/2.0": host.Client()}}
	one := host.Client().Transport.(*http.Transport).Clone()
	one.ForceAttemptHTTP2, one.TLSNextProto = false, map[string]func(string, *tls.Conn) http.RoundTripper{}
	one.TLSClientConfig.NextProtos = []string{"http/1.1"}
	h.clients["HTTP/1.1"] = &http.Client{Transport: one}
	t.Cleanup(one.CloseIdleConnections)
	for _, client := range h.clients {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return h
}

// lockedBuffer takes the log of concurrent requests.
type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

type formRequest struct {
	method, path, user, contentType, origin string
	body                                    []byte
	chunked                                 bool
	protocol                                string
}

func (h *formHost) send(request formRequest) (*http.Response, string) {
	h.t.Helper()
	var body io.Reader = bytes.NewReader(request.body)
	if request.chunked {
		// Hides the length from net/http.
		body = io.MultiReader(body)
	}
	if request.method == "" {
		request.method = http.MethodPost
	}
	if request.protocol == "" {
		request.protocol = "HTTP/1.1"
	}
	r, err := http.NewRequest(request.method, h.url+request.path, body)
	if err != nil {
		h.t.Fatal(err)
	}
	if request.contentType == "" {
		request.contentType = formType
	}
	r.Header.Set("Content-Type", request.contentType)
	if request.origin != "" {
		r.Header.Set("Origin", request.origin)
	}
	if request.user != "" {
		r.SetBasicAuth(request.user, "secret")
	}
	response, err := h.clients[request.protocol].Do(r)
	if err != nil {
		h.t.Fatalf("%s %s: %v", request.method, request.path, err)
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	if response.Proto != request.protocol {
		h.t.Fatalf("served with %s, want %s", response.Proto, request.protocol)
	}
	return response, string(text)
}

func (h *formHost) requireRefused(response *http.Response, body string) {
	h.t.Helper()
	if response.StatusCode != http.StatusRequestEntityTooLarge || body != "" || response.Header.Get("Cache-Control") != "no-store" {
		h.t.Errorf("answer %d %q with Cache-Control %q, want 413, no body and no-store", response.StatusCode, body, response.Header.Get("Cache-Control"))
	}
}

// padded returns form with a parameter nobody knows, size bytes long in all.
func padded(form string, size int) []byte {
	return []byte(form + "&pad=" + strings.Repeat("a", size-len(form)-len("&pad=")))
}

const (
	defaultFormLimit = 1 << 20
	tokenForm        = "grant_type=client_credentials&scope=api"
)

func TestFormBodyLimit(t *testing.T) {
	t.Parallel()

	h := newFormHost(t, nil)
	type endpoint struct {
		form, user string
		status     int
	}
	endpoints := map[string]endpoint{
		wicket.ProtocolRoutePathsToken:                     {tokenForm, "app", http.StatusOK},
		wicket.ProtocolRoutePathsIntrospection:             {"token=unknown", "resource", http.StatusOK},
		wicket.ProtocolRoutePathsRevocation:                {"token=unknown", "app", http.StatusOK},
		wicket.ProtocolRoutePathsDeviceAuthorization:       {"scope=api", "device", http.StatusOK},
		wicket.ProtocolRoutePathsBackchannelAuthentication: {"scope=api", "app", http.StatusBadRequest},
		wicket.ProtocolRoutePathsPushedAuthorization: {"response_type=code&scope=api&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_challenge_method=S256&code_challenge=" +
			strings.Repeat("a", 43), "web", http.StatusCreated},
		// An unknown client leads to the error page.
		wicket.ProtocolRoutePathsAuthorize:               {"client_id=unknown", "", http.StatusFound},
		wicket.ProtocolRoutePathsUserInfo:                {"access_token=unknown", "", http.StatusUnauthorized},
		wicket.ProtocolRoutePathsEndSession:              {"state=x", "", http.StatusFound},
		wicket.ProtocolRoutePathsMtlsToken:               {tokenForm, "app", http.StatusOK},
		wicket.ProtocolRoutePathsMtlsIntrospection:       {"token=unknown", "resource", http.StatusOK},
		wicket.ProtocolRoutePathsMtlsRevocation:          {"token=unknown", "app", http.StatusOK},
		wicket.ProtocolRoutePathsMtlsDeviceAuthorization: {"scope=api", "device", http.StatusOK},
	}
	for path, endpoint := range endpoints {
		path = "/" + path
		for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
			for _, chunked := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/chunked %v", strings.TrimPrefix(path, "/connect/"), protocol, chunked), func(t *testing.T) {
					host := *h
					host.t = t
					request := formRequest{path: path, user: endpoint.user, protocol: protocol, chunked: chunked}
					for name, body := range map[string][]byte{"small": []byte(endpoint.form), "at the limit": padded(endpoint.form, defaultFormLimit)} {
						request.body = body
						if response, text := host.send(request); response.StatusCode != endpoint.status {
							t.Errorf("%s: %d %.200s, want %d", name, response.StatusCode, text, endpoint.status)
						}
					}
					for _, size := range []int{defaultFormLimit + 1, 9 << 20} {
						request.body = padded(endpoint.form, size)
						host.requireRefused(host.send(request))
					}
				})
			}
		}
	}

	line := linesWith(h.log.String(), "level=WARN", "hosting: request refused: its form is larger than the limit", "method=POST", "path=/connect/introspect")
	if len(line) != 8 {
		t.Errorf("%d warnings about introspection, want 8", len(line))
	}
	if strings.Contains(h.log.String(), "aaaaaaaa") {
		t.Error("the log holds a part of a form")
	}
}

func TestFormBodyLimitReachesOnlyForms(t *testing.T) {
	t.Parallel()

	h := newFormHost(t, func(cfg *ServerConfig, _ *config_options.WicketOptions) { cfg.EnableCors() })
	large := padded(tokenForm, 2<<20)

	t.Run("a pushed request reaches the validator", func(t *testing.T) {
		form := "response_type=code&request="
		body := []byte(form + strings.Repeat("a", defaultFormLimit-len(form)))
		response, text := h.send(formRequest{path: "/" + wicket.ProtocolRoutePathsPushedAuthorization, user: "web", body: body})
		if response.StatusCode != http.StatusBadRequest || !strings.Contains(text, "\"error\"") {
			t.Errorf("answer %d %s, want the error of the validator", response.StatusCode, text)
		}
		h.requireRefused(h.send(formRequest{path: "/" + wicket.ProtocolRoutePathsPushedAuthorization, user: "web", body: append(body, 'a')}))
	})
	t.Run("across origins", func(t *testing.T) {
		response, text := h.send(formRequest{path: "/connect/token", body: large, origin: "https://app.example"})
		h.requireRefused(response, text)
		if got := response.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example" {
			t.Errorf("Access-Control-Allow-Origin %q", got)
		}
		response, _ = h.send(formRequest{path: "/connect/token", body: large, origin: "https://other.example"})
		if got := response.Header.Get("Access-Control-Allow-Origin"); response.StatusCode != http.StatusRequestEntityTooLarge || got != "" {
			t.Errorf("another origin: %d, Access-Control-Allow-Origin %q", response.StatusCode, got)
		}
	})
	t.Run("page of the host", func(t *testing.T) {
		if response, text := h.send(formRequest{path: "/account/login", body: large}); response.StatusCode != http.StatusOK || text != fmt.Sprint(len(large)) {
			t.Errorf("answer %d %s, want 200 and %d", response.StatusCode, text, len(large))
		}
	})
	t.Run("another media type", func(t *testing.T) {
		small, _ := h.send(formRequest{path: "/connect/token", user: "app", contentType: "application/json", body: []byte("{}")})
		response, _ := h.send(formRequest{path: "/connect/token", user: "app", contentType: "application/json", body: large})
		if response.StatusCode != small.StatusCode || response.StatusCode == http.StatusRequestEntityTooLarge {
			t.Errorf("answer %d, for a small body %d", response.StatusCode, small.StatusCode)
		}
	})
	t.Run("media type with parameters", func(t *testing.T) {
		// net/http reads the form of an invalid parameter and reports an error.
		for contentType, want := range map[string]int{
			"Application/X-WWW-Form-Urlencoded; charset=utf-8": http.StatusOK,
			formType + "; broken":                              http.StatusBadRequest,
		} {
			if response, _ := h.send(formRequest{path: "/connect/token", user: "app", contentType: contentType, body: []byte(tokenForm)}); response.StatusCode != want {
				t.Errorf("%s: %d for a small form, want %d", contentType, response.StatusCode, want)
			}
			h.requireRefused(h.send(formRequest{path: "/connect/token", user: "app", contentType: contentType, body: large}))
		}
	})
	t.Run("another method", func(t *testing.T) {
		for _, method := range []string{http.MethodPut, http.MethodPatch} {
			h.requireRefused(h.send(formRequest{method: method, path: "/connect/token", body: large}))
		}
		if response, _ := h.send(formRequest{method: http.MethodDelete, path: "/connect/token", body: large}); response.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("DELETE: %d, want 405", response.StatusCode)
		}
	})
}

func TestFormBodyLimitOfClosedEndpoints(t *testing.T) {
	t.Parallel()

	h := newFormHost(t, func(_ *ServerConfig, options *config_options.WicketOptions) {
		options.Endpoints.EnableTokenEndpoint = false
	})
	if response, _ := h.send(formRequest{path: "/connect/token", user: "app", body: []byte(tokenForm)}); response.StatusCode != http.StatusNotFound {
		t.Errorf("small form: %d, want 404", response.StatusCode)
	}
	h.requireRefused(h.send(formRequest{path: "/connect/token", user: "app", body: padded(tokenForm, 2<<20)}))
}

func TestFormBodyLimitBehindLayersOfTheHost(t *testing.T) {
	t.Parallel()

	t.Run("smaller limit", func(t *testing.T) {
		h := newFormHost(t, nil, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Body = http.MaxBytesReader(w, r.Body, 1000)
				next.ServeHTTP(w, r)
			})
		})
		if response, _ := h.send(formRequest{path: "/connect/token", user: "app", body: padded(tokenForm, 1000)}); response.StatusCode != http.StatusOK {
			t.Errorf("at the limit: %d", response.StatusCode)
		}
		h.requireRefused(h.send(formRequest{path: "/connect/token", user: "app", body: padded(tokenForm, 1001)}))
	})
	// The form is in memory already.
	t.Run("form parsed before", func(t *testing.T) {
		h := newFormHost(t, nil, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				next.ServeHTTP(w, r)
			})
		})
		if response, text := h.send(formRequest{path: "/connect/token", user: "app", body: padded(tokenForm, 2<<20)}); response.StatusCode != http.StatusOK {
			t.Errorf("answer %d %s", response.StatusCode, text)
		}
	})
}

// A form that cannot be read to its end is not too large: the endpoint answers.
func TestBrokenFormsAreAnsweredByTheEndpoint(t *testing.T) {
	t.Parallel()

	h := newFormHost(t, nil)
	authorization := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("app:secret")) + "\r\n"
	for path, want := range map[string]int{
		"/connect/token":               http.StatusBadRequest,
		"/connect/deviceauthorization": http.StatusBadRequest,
		"/connect/revocation":          http.StatusBadRequest,
		"/connect/introspect":          http.StatusBadRequest,
		"/connect/authorize":           http.StatusUnsupportedMediaType,
	} {
		for name, rest := range map[string]string{
			"malformed":              "Content-Length: 5\r\n\r\na=%zz",
			"cut off":                "Content-Length: 100\r\n\r\n" + tokenForm,
			"cut off between chunks": "Transfer-Encoding: chunked\r\n\r\n5\r\na=b&c\r\n",
		} {
			t.Run(strings.TrimPrefix(path, "/connect/")+"/"+name, func(t *testing.T) {
				address := strings.TrimPrefix(h.url, "https://")
				raw, err := net.Dial("tcp", address)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
				if _, err := conn.Write([]byte("POST " + path + " HTTP/1.1\r\nHost: " + address + "\r\nContent-Type: " + formType + "\r\n" + authorization + rest)); err != nil {
					t.Fatal(err)
				}
				// The client sends no more, and still reads the answer.
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
				if response.StatusCode != want {
					t.Errorf("status %d, want %d", response.StatusCode, want)
				}
			})
		}
	}
}

func TestSetMaxFormBodySize(t *testing.T) {
	t.Parallel()

	for size, accepted := range map[int64]bool{
		0: false, -1: false, 1000: false, 128<<10 - 1: false, 128 << 10: true, 10 << 20: true, 10<<20 + 1: false,
	} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			t.Parallel()
			if !accepted {
				text := panicText(t, func() { NewServerConfig().SetMaxFormBodySize(size) })
				if text != fmt.Sprintf("SetMaxFormBodySize: %d is not between 131072 and 10485760", size) {
					t.Errorf("panic text %q", text)
				}
				return
			}
			h := newFormHost(t, func(cfg *ServerConfig, _ *config_options.WicketOptions) { cfg.SetMaxFormBodySize(size) })
			if response, text := h.send(formRequest{path: "/connect/token", user: "app", body: padded(tokenForm, int(size))}); response.StatusCode != http.StatusOK {
				t.Errorf("at the limit: %d %.200s", response.StatusCode, text)
			}
			h.requireRefused(h.send(formRequest{path: "/connect/token", user: "app", body: padded(tokenForm, int(size)+1)}))
		})
	}
	if hosting.DefaultMaxFormBodyBytes != defaultFormLimit {
		t.Errorf("default limit %d", hosting.DefaultMaxFormBodyBytes)
	}
}
