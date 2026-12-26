// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/netguard"
	storage_models "github.com/gonewx/wicket/storage/models"
)

const (
	// jwtRequestUriFetchTimeout bounds a fetch as a whole: the policy, the
	// name resolution, the connection, the TLS handshake and the content.
	jwtRequestUriFetchTimeout = 10 * time.Second
	// jwtRequestUriMaxHeaderBytes bounds the response headers. The content is
	// bounded by InputLengthRestrictions.Jwt.
	jwtRequestUriMaxHeaderBytes = 64 << 10
	// jwtRequestUriMediaType is the media type of a request object, RFC 9101
	// section 10.4.2.
	jwtRequestUriMediaType = "application/oauth-authz-req+jwt"

	// maxFetches is how many fetches run at a time in this process, and
	// maxFetchesOfClient how many of them for one client: a client_id is
	// public, and one alone must not stop the fetches of all others.
	maxFetches         = 64
	maxFetchesOfClient = 16
	// fetchRefusalLogInterval is the shortest time between two log entries
	// about fetches refused because of these limits.
	fetchRefusalLogInterval = time.Minute
)

// The reasons a fetch fails for, as they appear in the log.
const (
	fetchInvalidUri     = "invalid_uri"
	fetchNotAllowed     = "not_allowed"
	fetchRefusedAddress = "refused_address"
	fetchTimeout        = "timeout"
	fetchCanceled       = "canceled"
	fetchTransport      = "transport"
	fetchStatus         = "status"
	fetchContentType    = "content_type"
	fetchTooLarge       = "too_large"
	fetchEmpty          = "empty"
)

// JwtRequestUriPolicy reports whether the server may fetch a request object
// from uri, which client sent as its request_uri. uri is the value as it was
// sent, with its fragment.
//
// It is called before every fetch, before the user or the client is
// authenticated, and concurrently, so it should only look into memory or a
// cache. It has to return when ctx ends and must not panic: the panic is not
// recovered here.
type JwtRequestUriPolicy func(ctx context.Context, client *storage_models.Client, uri string) bool

// JwtRequestUriHttpClient fetches the request objects of request_uri
// parameters. Anybody who knows a client_id chooses the address, so it fetches
// from https addresses only, follows no redirect, bounds the time, the size and
// the number of fetches under way and, with its own HTTP client, connects to
// public addresses only.
type JwtRequestUriHttpClient struct {
	client         *http.Client
	options        *config_options.WicketOptions
	fetches        *fetchLimiter
	policy         JwtRequestUriPolicy
	requestContext func() context.Context
	logger         *slog.Logger
}

// NewJwtRequestUriHttpClient returns a fetcher that sends its requests with a
// shallow copy of client, whose transport is used as it is: addresses and
// proxies are then not restricted.
//
// With nil, and with http.DefaultClient, which is what the container passes, it
// uses a transport of its own that refuses non-public addresses and uses no
// proxy. Pass a client of your own, such as &http.Client{}, to avoid that.
func NewJwtRequestUriHttpClient(client *http.Client, options *config_options.WicketOptions) *JwtRequestUriHttpClient {
	copied := http.Client{}
	if client == nil || client == http.DefaultClient {
		copied.Transport = jwtRequestUriTransport()
	} else {
		copied = *client
	}
	copied.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &JwtRequestUriHttpClient{client: &copied, options: options, fetches: processFetches}
}

// SetPolicy sets the function that decides which addresses may be fetched. With
// nil, the default, it is up to the other restrictions.
func (c *JwtRequestUriHttpClient) SetPolicy(policy JwtRequestUriPolicy) {
	c.policy = policy
}

// SetRequestContext sets the function that returns the context a fetch ends
// with, that of the HTTP request being served. It is called for every fetch;
// without one, or when it returns nil, only the time limit applies.
func (c *JwtRequestUriHttpClient) SetRequestContext(requestContext func() context.Context) {
	c.requestContext = requestContext
}

// SetLogger sets the logger for fetches refused because too many are under way.
// Without one slog.Default() is used.
func (c *JwtRequestUriHttpClient) SetLogger(logger *slog.Logger) {
	c.logger = logger
}

// GetJwt fetches the request object of client from uri.
//
// The error names a fixed reason, the client and the host. It holds neither the
// rest of the address nor what was found there, so that it can be logged.
//
// While too many fetches are under way GetJwt returns at once with an empty
// string and no error: the caller logs every error, and here the entries are
// limited to one a minute.
func (c *JwtRequestUriHttpClient) GetJwt(uri string, client *storage_models.Client) (string, error) {
	clientId := ""
	if client != nil {
		clientId = client.ClientId
	}
	host := ""
	fail := func(reason string) (string, error) {
		return "", fmt.Errorf("%s (client %q, host %q)", reason, clientId, host)
	}

	address, err := url.Parse(uri)
	if err != nil {
		return fail(fetchInvalidUri)
	}
	host = address.Host
	if address.Scheme != "https" || address.Hostname() == "" || address.User != nil {
		return fail(fetchInvalidUri)
	}

	parent := context.Background()
	if c.requestContext != nil {
		if current := c.requestContext(); current != nil {
			parent = current
		}
	}
	ctx, cancel := context.WithTimeout(parent, jwtRequestUriFetchTimeout)
	defer cancel()

	// The policy comes before the place: addresses it refuses must not use up
	// the places.
	allowed := c.policy == nil || c.policy(ctx, client, uri)
	if err := ctx.Err(); err != nil {
		return fail(failedFetchReason(ctx, err))
	}
	if !allowed {
		return fail(fetchNotAllowed)
	}

	refused, ok := c.fetches.take(clientId)
	if !ok {
		if refused > 0 {
			logger := c.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Warn("request_uri not fetched, too many fetches are under way", slog.String("clientId", clientId), slog.Int("refused", refused))
		}
		return "", nil
	}
	// Deferred, so that the place is given back also when the transport of the
	// host panics.
	defer c.fetches.giveBack(clientId)

	object, reason := c.fetch(ctx, uri)
	if reason != "" {
		return fail(reason)
	}
	return object, nil
}

// fetch returns the content at uri, or the reason why there is none.
func (c *JwtRequestUriHttpClient) fetch(ctx context.Context, uri string) (object, reason string) {
	request, err := http.NewRequestWithContext(context.WithValue(ctx, fetchContextKey{}, ctx), http.MethodGet, uri, nil)
	if err != nil {
		return "", fetchInvalidUri
	}
	request.Header.Set("Accept", jwtRequestUriMediaType+", */*;q=0.1")

	response, err := c.client.Do(request)
	if err != nil {
		return "", failedFetchReason(ctx, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < 200 || response.StatusCode > 299 {
		return "", fetchStatus
	}
	if c.options.StrictJarValidation {
		// The parameters do not matter, not even malformed ones.
		if mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type")); mediaType != jwtRequestUriMediaType {
			return "", fetchContentType
		}
	}

	limit := c.options.InputLengthRestrictions.Jwt
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	switch {
	case err != nil:
		return "", failedFetchReason(ctx, err)
	case len(body) > limit:
		return "", fetchTooLarge
	case len(body) == 0:
		return "", fetchEmpty
	}
	return string(body), ""
}

// failedFetchReason tells why a fetch with ctx ended with err.
func failedFetchReason(ctx context.Context, err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, netguard.ErrRefusedAddress):
		return fetchRefusedAddress
	case errors.Is(ctx.Err(), context.Canceled):
		return fetchCanceled
	case ctx.Err() != nil, errors.As(err, &netErr) && netErr.Timeout():
		return fetchTimeout
	default:
		return fetchTransport
	}
}

// fetchContextKey is the key under which the context of a fetch travels in the
// context of its HTTP request.
type fetchContextKey struct{}

// jwtRequestUriTransport is the one transport of all fetchers without a client
// of the host. It refuses non-public addresses at the moment it connects, after
// the name is resolved, see package netguard.
var jwtRequestUriTransport = sync.OnceValue(func() *http.Transport {
	return newJwtRequestUriTransport(newJwtRequestUriDialer().DialContext)
})

// newJwtRequestUriDialer returns the dialer of jwtRequestUriTransport.
func newJwtRequestUriDialer() *net.Dialer {
	dialer := netguard.NewDialer()
	dialer.Timeout = jwtRequestUriFetchTimeout
	return dialer
}

// newJwtRequestUriTransport returns a transport that connects with dial and
// whose connections end with the fetch they were made for.
//
// http.Transport detaches dials and TLS handshakes from the request, so that
// others can use the connection; they would go on after a browser has
// disconnected, and would not count as fetches under way. Therefore dial gets the context of the fetch, and the connection is
// closed when that ends. No connection can be shared then, neither one after
// the other nor with HTTP/2.
//
// There is no limit of connections to one host: http.Transport makes requests
// wait for it, whichever client they are for.
func newJwtRequestUriTransport(dial func(ctx context.Context, network, address string) (net.Conn, error)) *http.Transport {
	transport := netguard.NewTransport()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if fetch, ok := ctx.Value(fetchContextKey{}).(context.Context); ok {
			ctx = fetch
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		context.AfterFunc(ctx, func() { _ = conn.Close() })
		return conn, nil
	}
	transport.DisableKeepAlives = true
	transport.ForceAttemptHTTP2 = false
	transport.TLSHandshakeTimeout = jwtRequestUriFetchTimeout
	transport.MaxResponseHeaderBytes = jwtRequestUriMaxHeaderBytes
	return transport
}

// processFetches holds the places of all fetchers of the process. The container
// makes a new fetcher for every request, so places of its own would limit
// nothing.
var processFetches = &fetchLimiter{}

// fetchLimiter hands out the places for fetches under way. It never makes a
// fetch wait. The zero value is ready for use.
type fetchLimiter struct {
	mu       sync.Mutex
	total    int
	byClient map[string]int

	// refused counts the refusals since the last one that was reported.
	refused  int
	reported time.Time
}

// take takes a place for a fetch of the client, which has to be given back when
// ok is true. When ok is false, a refused above zero asks the caller to log it:
// it is the number of refusals since the last time, this one included.
func (l *fetchLimiter) take(clientId string) (refused int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total < maxFetches && l.byClient[clientId] < maxFetchesOfClient {
		if l.byClient == nil {
			l.byClient = map[string]int{}
		}
		l.total++
		l.byClient[clientId]++
		return 0, true
	}
	l.refused++
	if now := time.Now(); l.reported.IsZero() || now.Sub(l.reported) >= fetchRefusalLogInterval {
		refused, l.refused, l.reported = l.refused, 0, now
	}
	return refused, false
}

// giveBack gives a place of the client back. Clients without a place are not
// kept: with dynamic registration there is no end to them.
func (l *fetchLimiter) giveBack(clientId string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.byClient[clientId]--; l.byClient[clientId] <= 0 {
		delete(l.byClient, clientId)
	}
}
