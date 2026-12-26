// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/internal/refusedaddr"
	"github.com/gonewx/wicket/models/messages"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// trustingTransport reaches the test servers of this process, whose
// certificates nobody else trusts.
var trustingTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

func inject(c *di.ServerConfig) {
	c.SetJwtRequestUriHttpClient(&http.Client{Transport: trustingTransport})
}

type referenceScene struct {
	t       *testing.T
	fixture *requestObjectFixture
	server  *httptest.Server
	plain   *httptest.Server
	hits    atomic.Int64
	// connections counts the connections to server, also those that end
	// before a request because its certificate is not trusted.
	connections atomic.Int64
	arrived     chan struct{}
	ended       chan struct{}
}

func newReferenceScene(t *testing.T, configure func(*di.ServerConfig)) *referenceScene {
	t.Helper()
	s := &referenceScene{t: t, arrived: make(chan struct{}, 100), ended: make(chan struct{}, 100)}
	var object string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		switch r.URL.Path {
		case "/typed":
			w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
			fmt.Fprint(w, object)
		case "/object":
			fmt.Fprint(w, object)
		case "/text":
			fmt.Fprint(w, "internal page")
		case "/empty":
		case "/limit":
			fmt.Fprint(w, strings.Repeat("a", s.fixture.pipeline.Options.InputLengthRestrictions.Jwt))
		case "/large":
			fmt.Fprint(w, strings.Repeat("a", 60000))
		case "/redirect":
			http.Redirect(w, r, "/object", http.StatusFound)
		case "/silent":
			s.arrived <- struct{}{}
			<-r.Context().Done()
			s.ended <- struct{}{}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	s.server = httptest.NewUnstartedServer(handler)
	s.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.connections.Add(1)
		}
	}
	s.server.StartTLS()
	t.Cleanup(s.server.Close)
	s.plain = httptest.NewServer(handler)
	t.Cleanup(s.plain.Close)
	s.fixture = newRequestObjectFixture(t, func(c *di.ServerConfig) {
		if configure != nil {
			configure(c)
		}
	})
	s.fixture.pipeline.Options.Endpoints.EnableJwtRequestUri = true
	object = signRequestObject(t, s.fixture.client.ClientId, s.fixture.pipeline.TestServer.URL, s.fixture.certSigningKey(t), jwa.RS256(), s.fixture.requestClaims(), "oauth-authz-req+jwt")
	return s
}

func (s *referenceScene) link(uri string) string {
	s.t.Helper()
	target, err := s.fixture.pipeline.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{
		ClientId: s.fixture.client.ClientId, ResponseType: "id_token", Extra: url.Values{"request_uri": {uri}},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return target.String()
}

// open sends the browser with uri and returns what the error page shows, nil
// when the login page is reached.
func (s *referenceScene) open(uri string) *messages.ErrorMessage {
	s.t.Helper()
	p := s.fixture.pipeline
	p.ErrorMessage, p.LoginRequest = nil, nil
	if _, err := p.BrowserClient.Get(s.link(uri)); err != nil {
		s.t.Fatal(err)
	}
	if (p.ErrorMessage == nil) == (p.LoginRequest == nil) {
		s.t.Fatalf("%s: error %+v, login %v", uri, p.ErrorMessage, p.LoginRequest != nil)
	}
	return p.ErrorMessage
}

// requireUnavailable checks the one answer to every request_uri that yields no
// acceptable request object.
func (s *referenceScene) requireUnavailable(uri string) {
	s.t.Helper()
	m := s.open(uri)
	if m == nil {
		s.t.Errorf("%s accepted", uri)
		return
	}
	if m.Error != wicket.AuthorizeErrorsInvalidRequestUri.Error() || m.ErrorDescription != "" || m.RedirectUri != "" {
		s.t.Errorf("%s: %+v", uri, m)
	}
}

// hang sends n requests for an object that never comes, waits until each has
// reached the server, and returns a function that disconnects them.
func (s *referenceScene) hang(n int) (disconnect func()) {
	s.t.Helper()
	ctx, cancel := context.WithCancel(s.t.Context())
	done := make(chan struct{}, n)
	target := s.link(s.server.URL + "/silent")
	for range n {
		go func() {
			defer func() { done <- struct{}{} }()
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if response, err := http.DefaultTransport.RoundTrip(request); err == nil {
				_ = response.Body.Close()
			}
		}()
	}
	for range n {
		<-s.arrived
	}
	return func() {
		cancel()
		for range n {
			<-done
			<-s.ended
		}
	}
}

func TestRequestUriAnswersDoNotTellWhatWasFound(t *testing.T) {
	s := newReferenceScene(t, inject)
	if m := s.open(s.server.URL + "/object"); m != nil {
		t.Fatalf("valid object refused: %+v", m)
	}
	for _, uri := range []string{
		s.server.URL + "/text", s.server.URL + "/empty", s.server.URL + "/limit", s.server.URL + "/large",
		s.server.URL + "/redirect", s.server.URL + "/missing", "https://" + refusedaddr.New(t) + "/x",
		s.plain.URL + "/object", "https://user@" + s.server.Listener.Addr().String() + "/object",
		"https:///object", "ftp://a.example/x", "https://%zz", " " + s.server.URL + "/text ",
	} {
		s.requireUnavailable(uri)
	}
	if m := s.open(s.server.URL + "/" + strings.Repeat("a", 512)); m == nil || m.ErrorDescription != "request_uri is too long" {
		t.Errorf("long URI: %+v", m)
	}
}

// TestRequestUriDefaultClientRefusesInternalAddresses resolves the client from
// the container, as the server does.
func TestRequestUriDefaultClientRefusesInternalAddresses(t *testing.T) {
	s := newReferenceScene(t, nil)
	_, port, _ := net.SplitHostPort(s.server.Listener.Addr().String())
	for _, host := range []string{"127.0.0.1", "localhost", "2130706433", "[::ffff:127.0.0.1]"} {
		s.requireUnavailable("https://" + host + ":" + port + "/object")
	}
	if n := s.connections.Load(); n != 0 {
		t.Fatalf("%d connections to the internal server", n)
	}

	// The unspecified address is this machine, with a zone as well.
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 here: %v", err)
	}
	defer listener.Close()
	_, port, _ = net.SplitHostPort(listener.Addr().String())
	for _, host := range []string{"[::1]", "[::]", "[::%25lo]"} {
		s.requireUnavailable("https://" + host + ":" + port + "/object")
	}
	// Connections are accepted in their order, so the first one has to be the
	// one made here.
	own, err := net.Dial("tcp6", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	first, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if first.RemoteAddr().String() != own.LocalAddr().String() {
		t.Fatal("a connection to the internal IPv6 listener")
	}
}

// TestRequestUriInjectedDefaultClient: a host that names http.DefaultClient
// gets it, without the restrictions of the default.
func TestRequestUriInjectedDefaultClient(t *testing.T) {
	for name, client := range map[string]*http.Client{"http.DefaultClient": http.DefaultClient, "zero client": {}} {
		s := newReferenceScene(t, func(c *di.ServerConfig) { c.SetJwtRequestUriHttpClient(client) })
		// The certificate is not trusted, but the address is reached.
		s.requireUnavailable(s.server.URL + "/object")
		if n := s.connections.Load(); n == 0 {
			t.Errorf("%s: no connection to the server", name)
		}
	}
}

func TestRequestUriPolicy(t *testing.T) {
	var allowed string
	var asked []string
	s := newReferenceScene(t, func(c *di.ServerConfig) {
		inject(c)
		c.SetJwtRequestUriPolicy(func(_ context.Context, client *storage_models.Client, uri string) bool {
			asked = append(asked, client.ClientId+" "+uri)
			return uri == allowed
		})
	})
	allowed = s.server.URL + "/object#hash"
	if m := s.open(allowed); m != nil {
		t.Fatalf("registered URI refused: %+v", m)
	}
	hits := s.hits.Load()
	s.requireUnavailable(s.server.URL + "/object")
	if s.hits.Load() != hits || !slices.Contains(asked, "client "+allowed) {
		t.Fatalf("hits %d, want %d; asked %v", s.hits.Load(), hits, asked)
	}
}

// TestRequestUriPolicyPanic: the panic reaches the HTTP server, which drops the
// connection; nothing is fetched and no place stays taken.
func TestRequestUriPolicyPanic(t *testing.T) {
	panics := true
	s := newReferenceScene(t, func(c *di.ServerConfig) {
		inject(c)
		c.SetJwtRequestUriPolicy(func(context.Context, *storage_models.Client, string) bool {
			if panics {
				panic("policy")
			}
			return true
		})
	})
	request, _ := http.NewRequest(http.MethodGet, s.link(s.server.URL+"/object"), nil)
	for range 20 {
		response, err := http.DefaultTransport.RoundTrip(request)
		if err == nil {
			_ = response.Body.Close()
			t.Fatalf("answered with %d", response.StatusCode)
		}
	}
	if n := s.hits.Load(); n != 0 {
		t.Fatalf("%d fetches", n)
	}
	panics = false
	if m := s.open(s.server.URL + "/object"); m != nil {
		t.Fatalf("%+v", m)
	}
}

func TestRequestUriMediaTypeUnderStrictValidation(t *testing.T) {
	s := newReferenceScene(t, inject)
	s.fixture.pipeline.Options.StrictJarValidation = true
	if m := s.open(s.server.URL + "/typed"); m != nil {
		t.Fatalf("typed answer refused: %+v", m)
	}
	s.requireUnavailable(s.server.URL + "/object")
}

// TestRequestUriFetchesAreLimited holds every place of the client, shows that
// the next request is refused without a fetch, and that places are free again
// once the browsers have disconnected.
func TestRequestUriFetchesAreLimited(t *testing.T) {
	s := newReferenceScene(t, inject)
	disconnect := s.hang(16)
	hits := s.hits.Load()
	s.requireUnavailable(s.server.URL + "/object")
	if n := s.hits.Load(); n != hits {
		t.Fatalf("%d fetches beyond the limit", n-hits)
	}
	disconnect()
	// The server gives the places back a moment after the last disconnect.
	for s.open(s.server.URL+"/object") != nil {
		runtime.Gosched()
	}
}

// endRecordingTransport never answers and reports why it gave up.
type endRecordingTransport struct {
	arrived chan struct{}
	ended   chan error
}

func (e endRecordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	e.arrived <- struct{}{}
	<-r.Context().Done()
	e.ended <- r.Context().Err()
	return nil, r.Context().Err()
}

// TestRequestUriFetchEndsWithTheBrowser: the fetch is canceled, it does not run
// into its time limit.
func TestRequestUriFetchEndsWithTheBrowser(t *testing.T) {
	transport := endRecordingTransport{arrived: make(chan struct{}, 1), ended: make(chan error, 1)}
	s := newReferenceScene(t, func(c *di.ServerConfig) { c.SetJwtRequestUriHttpClient(&http.Client{Transport: transport}) })
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	go func() {
		<-transport.arrived
		disconnect()
	}()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.link("https://rp.example/request.jwt"), nil)
	if response, err := http.DefaultTransport.RoundTrip(request); err == nil {
		_ = response.Body.Close()
		t.Fatal("answered")
	}
	if err := <-transport.ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("fetch ended with %v", err)
	}
}

type closeTrackingTransport struct {
	http.RoundTripper
	closed atomic.Int64
}

func (c *closeTrackingTransport) Close() error { c.closed.Add(1); return nil }

func TestRequestUriInjectedClientStaysTheHosts(t *testing.T) {
	transport := &closeTrackingTransport{RoundTripper: trustingTransport}
	client := &http.Client{Transport: transport}
	s := newReferenceScene(t, func(c *di.ServerConfig) { c.SetJwtRequestUriHttpClient(client) })
	for range 3 {
		if m := s.open(s.server.URL + "/object"); m != nil {
			t.Fatalf("%+v", m)
		}
	}
	if transport.closed.Load() != 0 || client.CheckRedirect != nil || client.Timeout != 0 {
		t.Fatalf("closed %d, client %+v", transport.closed.Load(), client)
	}
}

// TestRequestUriIsFetchedOnce: the way back from the login page does not need
// the request object to be served any more.
func TestRequestUriIsFetchedOnce(t *testing.T) {
	inBubble(t, sceneOptions{form: formReference}, func(t *testing.T, s *loginScene) {
		address := s.address(url.Values{"unrelated": {"fetched once"}})
		entered := s.open(address)
		s.requirePage(entered, "login")
		target, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		requestObjects.objects.Delete(target.Query().Get(wicket.AuthorizeRequestRequestUri))
		s.authenticate("alice")
		s.requireCode(s.open(entered.returnUrl))
		s.requirePage(s.open(address), "error")
	})
}
