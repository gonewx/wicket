// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/auth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sentToken  = "token/with+reserved=signs"
	sentSecret = "client secret & more"
	sentCode   = "authorization-code/1"
	// plainSecret has only characters an error code may have.
	plainSecret = "plain-secret-value"
)

// credentialForms are the ways the credentials of a request can be written.
func credentialForms() []string {
	var forms []string
	for _, value := range []string{sentToken, sentSecret, sentCode} {
		forms = append(forms, value, url.QueryEscape(value), url.PathEscape(value))
	}
	return forms
}

func requireNoCredential(t *testing.T, text string) {
	t.Helper()
	for _, form := range credentialForms() {
		require.NotContains(t, text, form)
	}
}

// credentialRequest is a request with a credential in its address, one in its
// Authorization header and two in its form.
func credentialRequest(t *testing.T, address string) *http.Request {
	t.Helper()
	form := url.Values{"client_id": {"public-client-id"}, "client_secret": {sentSecret}, "code": {sentCode}, "grant_type": {"authorization_code"}}
	request, err := http.NewRequest(http.MethodPost, address+"?"+url.Values{"access_token": {sentToken}, "fields": {"id,name,email"}}.Encode(), strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Authorization", "Bearer "+sentToken)
	return request
}

func TestSendBackchannelDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()

	for _, status := range []int{301, 302, 303, 307, 308} {
		for name, location := range map[string]string{"valid": "", "malformed": "http://not a host/%zz"} {
			t.Run(fmt.Sprintf("%d, %s location", status, name), func(t *testing.T) {
				t.Parallel()

				var followed, asked atomic.Int32
				second := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
				defer second.Close()
				if location == "" {
					location = second.URL
				}
				first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Location", location)
					w.WriteHeader(status)
				}))
				defer first.Close()

				// Closing a server closes connections of the default transport.
				transport := &http.Transport{}
				client := &http.Client{
					Transport:     transport,
					Timeout:       time.Minute,
					CheckRedirect: func(*http.Request, []*http.Request) error { asked.Add(1); return nil },
				}
				response, err := oauthcore.SendBackchannel(t.Context(), client, credentialRequest(t, first.URL))

				require.NoError(t, err)
				defer response.Body.Close()
				assert.Equal(t, status, response.StatusCode)
				assert.Empty(t, response.Header.Get("Location"))
				assert.Zero(t, followed.Load(), "requests to the second server")
				assert.Zero(t, asked.Load(), "calls of CheckRedirect")
				assert.Same(t, transport, client.Transport)
				assert.NotNil(t, client.CheckRedirect)
				assert.Equal(t, time.Minute, client.Timeout)
			})
		}
	}
}

// TestSendBackchannelKeepsSharedHeader lets the transport of the host answer
// every request with the same header.
func TestSendBackchannelKeepsSharedHeader(t *testing.T) {
	t.Parallel()

	shared := http.Header{"Location": {"https://elsewhere.example/"}}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusFound, Header: shared, Body: http.NoBody, Request: r}, nil
	})}
	var group sync.WaitGroup
	for range 20 {
		request := credentialRequest(t, "https://provider.example/token")
		group.Go(func() {
			response, err := oauthcore.SendBackchannel(context.Background(), client, request)
			if assert.NoError(t, err) {
				assert.Empty(t, response.Header.Get("Location"))
			}
		})
	}
	group.Wait()
	assert.Equal(t, "https://elsewhere.example/", shared.Get("Location"))
}

// timeoutError is a time-out that is no context error.
type timeoutError struct{ text string }

func (e timeoutError) Error() string { return e.text }
func (timeoutError) Timeout() bool   { return true }

func TestSendBackchannelErrorHasNoCredential(t *testing.T) {
	t.Parallel()

	errConnection := errors.New("connection reset")
	readForm := func(r *http.Request) string {
		body, _ := io.ReadAll(r.Body)
		return string(body)
	}
	tests := map[string]struct {
		fail func(*http.Request) error
		// want is the exact text, when it is known; is what the error matches.
		want    string
		is      error
		timeout bool
	}{
		"plain error": {
			fail: func(*http.Request) error { return errConnection }, want: "connection reset", is: errConnection,
		},
		"disconnected": {fail: func(*http.Request) error { return io.EOF }, want: "EOF", is: io.EOF},
		"public values stay": {
			fail: func(*http.Request) error { return errors.New("public-client-id asked for id,name,email") },
			want: "public-client-id asked for id,name,email",
		},
		"address": {fail: func(r *http.Request) error { return errors.New("cannot reach " + r.URL.String()) }},
		"address in an error of its own": {
			fail: func(r *http.Request) error {
				return fmt.Errorf("proxy: %w", &url.Error{Op: "Get", URL: "https://provider.example/", Err: io.EOF})
			},
		},
		"decoded token": {fail: func(r *http.Request) error { return errors.New("refused " + r.URL.Query().Get("access_token")) }},
		"path escaped token": {
			fail: func(r *http.Request) error {
				return errors.New("refused " + url.PathEscape(r.URL.Query().Get("access_token")))
			},
		},
		"authorization header": {fail: func(r *http.Request) error { return errors.New("sent " + r.Header.Get("Authorization")) }},
		"encoded form":         {fail: func(r *http.Request) error { return errors.New("sent " + readForm(r)) }},
		"decoded form": {fail: func(r *http.Request) error {
			form, _ := url.ParseQuery(readForm(r))
			return errors.New("sent " + form.Get("client_secret"))
		}},
		"address and cancellation": {
			fail: func(r *http.Request) error { return fmt.Errorf("%s: %w", r.URL, context.Canceled) }, is: context.Canceled,
		},
		"address and deadline": {
			fail: func(r *http.Request) error { return fmt.Errorf("%s: %w", r.URL, context.DeadlineExceeded) },
			is:   context.DeadlineExceeded, timeout: true,
		},
		"address and time-out of another kind": {
			fail: func(r *http.Request) error { return timeoutError{r.URL.String()} }, timeout: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { return nil, tc.fail(r) })}
			_, err := oauthcore.SendBackchannel(t.Context(), client, credentialRequest(t, "https://provider.example/me"))

			require.Error(t, err)
			for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
				requireNoCredential(t, text)
			}
			assert.NotContains(t, err.Error(), "provider.example")
			var addressed *url.Error
			assert.False(t, errors.As(err, &addressed), "the error matches *url.Error")
			if tc.want != "" {
				assert.EqualError(t, err, tc.want)
			}
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
			var timeout interface{ Timeout() bool }
			assert.Equal(t, tc.timeout, errors.As(err, &timeout) && timeout.Timeout(), "Timeout()")
		})
	}

	for name, header := range map[string]string{"bearer token": "Bearer " + sentToken, "header without a scheme": sentToken} {
		t.Run(name+" in the header only", func(t *testing.T) {
			t.Parallel()
			request, err := http.NewRequest(http.MethodGet, "https://provider.example/me", nil)
			require.NoError(t, err)
			request.Header.Set("Authorization", header)
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return nil, errors.New("refused " + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			})}
			_, err = oauthcore.SendBackchannel(t.Context(), client, request)
			require.EqualError(t, err, "backchannel request failed (*errors.errorString)")
		})
	}

	t.Run("password of basic authentication", func(t *testing.T) {
		t.Parallel()
		request, err := http.NewRequest(http.MethodGet, "https://provider.example/me", nil)
		require.NoError(t, err)
		request.SetBasicAuth("user", sentSecret)
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			_, password, _ := r.BasicAuth()
			return nil, errors.New("sent " + password)
		})}
		_, err = oauthcore.SendBackchannel(t.Context(), client, request)
		require.Error(t, err)
		requireNoCredential(t, err.Error())
	})

	t.Run("form that cannot be read again", func(t *testing.T) {
		t.Parallel()
		request := credentialRequest(t, "https://provider.example/token")
		request.GetBody = nil
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("sent " + readForm(r))
		})}
		_, err := oauthcore.SendBackchannel(t.Context(), client, request)
		require.Error(t, err)
		requireNoCredential(t, err.Error())
	})

	t.Run("time-out of the client", func(t *testing.T) {
		t.Parallel()
		silent, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer silent.Close()
		_, err = oauthcore.SendBackchannel(t.Context(), &http.Client{Timeout: 50 * time.Millisecond}, credentialRequest(t, "http://"+silent.Addr().String()))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		var timeout net.Error
		require.ErrorAs(t, err, &timeout)
		assert.True(t, timeout.Timeout())
		requireNoCredential(t, err.Error())
		assert.NotContains(t, err.Error(), silent.Addr().String())
	})
}

// brokenBody is a response body that fails with err after its text.
type brokenBody struct {
	io.Reader
	err    error
	closed atomic.Int32
}

func (b *brokenBody) Read(p []byte) (int, error) {
	if n, err := b.Reader.Read(p); err == nil {
		return n, nil
	}
	return 0, b.err
}

func (b *brokenBody) Close() error {
	b.closed.Add(1)
	return b.err
}

func TestSendBackchannelBodyErrorHasNoCredential(t *testing.T) {
	t.Parallel()

	errConnection := errors.New("connection reset")
	tests := map[string]struct {
		fail func(*http.Request) error
		want string // empty for a body that ends well
		is   error
	}{
		"end":               {fail: func(*http.Request) error { return io.EOF }},
		"plain error":       {fail: func(*http.Request) error { return errConnection }, want: "connection reset", is: errConnection},
		"ends early":        {fail: func(*http.Request) error { return io.ErrUnexpectedEOF }, want: "unexpected EOF", is: io.ErrUnexpectedEOF},
		"address":           {fail: func(r *http.Request) error { return errors.New("reading " + r.URL.String()) }, want: "backchannel request failed (*errors.errorString)"},
		"address, canceled": {fail: func(r *http.Request) error { return fmt.Errorf("%s: %w", r.URL, context.Canceled) }, want: "backchannel request failed (*fmt.wrapError)", is: context.Canceled},
	}
	for name, tc := range tests {
		// A form that cannot be read again must not change how a body ends.
		for _, readable := range []bool{true, false} {
			if !readable && name != "end" {
				continue
			}
			t.Run(fmt.Sprintf("%s, form readable %v", name, readable), func(t *testing.T) {
				t.Parallel()

				var body *brokenBody
				var sent *http.Response
				client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					body = &brokenBody{Reader: strings.NewReader("text"), err: tc.fail(r)}
					sent = &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body, Request: r}
					return sent, nil
				})}
				request := credentialRequest(t, "https://provider.example/me")
				if !readable {
					request.GetBody = nil
				}
				response, err := oauthcore.SendBackchannel(t.Context(), client, request)
				require.NoError(t, err)
				assert.Same(t, body, sent.Body, "the response of the transport changed")
				text, err := io.ReadAll(response.Body)
				assert.Equal(t, "text", string(text))
				closing := response.Body.Close()
				assert.EqualValues(t, 1, body.closed.Load())
				if tc.want == "" {
					require.NoError(t, err)
					return
				}
				require.EqualError(t, err, tc.want)
				require.EqualError(t, closing, tc.want)
				if tc.is != nil {
					assert.ErrorIs(t, err, tc.is)
				}
			})
		}
	}
}

// exchangeWith runs the code exchange of a handler with secret against
// transport and returns the token response or the failure.
func exchangeWith(t *testing.T, secret string, transport http.RoundTripper) (string, error) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "http://example.com/signin-oauth", nil)
	h := newEventErrorsOAuthHandler(t, oauthcore.NewEvents[*oauthcore.Options](), auth.NewProperties(), request, httptest.NewRecorder())
	h.Options.SetClientId("public-client-id")
	h.Options.SetClientSecret(secret)
	h.Options.SetBackchannel(&http.Client{Transport: transport})
	tokens, err := h.ExchangeCode(oauthcore.NewCodeExchangeContext(auth.NewProperties(), sentCode, "http://example.com/signin-oauth"))
	if err != nil {
		return "", err
	}
	return tokens.Response, tokens.Error
}

func TestExchangeCodeKeepsOnlyErrorCode(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		status int
		phrase string
		body   string
		want   string
	}{
		"error code":              {400, "400 Bad Request", `{"error":"invalid_grant","error_description":"the code ` + sentCode + ` was used"}`, `Status: 400 Bad Request;Headers: ;Body: {"error":"invalid_grant"};`},
		"reason phrase":           {400, "400 " + plainSecret, `{}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"unknown status":          {499, "499 " + plainSecret, `{"error":"slow_down"}`, `Status: 499;Headers: ;Body: {"error":"slow_down"};`},
		"redirect":                {307, "307 Moved", "", "Status: 307 Temporary Redirect;Headers: ;Body: ;"},
		"code repeats the secret": {400, "400 Bad Request", `{"error":"x_` + plainSecret + `"}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"longest code":            {400, "400 Bad Request", `{"error":"` + strings.Repeat("e", 64) + `"}`, `Status: 400 Bad Request;Headers: ;Body: {"error":"` + strings.Repeat("e", 64) + `"};`},
		"code too long":           {400, "400 Bad Request", `{"error":"` + strings.Repeat("e", 65) + `"}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"code with a space":       {400, "400 Bad Request", `{"error":"not a code"}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"code with a line break":  {400, "400 Bad Request", `{"error":"code\n"}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"object":                  {400, "400 Bad Request", `{"error":{"message":"bad","code":100}}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"nested":                  {400, "400 Bad Request", `{"details":{"error":"invalid_grant"}}`, "Status: 400 Bad Request;Headers: ;Body: ;"},
		"no JSON":                 {502, "502 Bad Gateway", "<html>" + plainSecret + "</html>", "Status: 502 Bad Gateway;Headers: ;Body: ;"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := exchangeWith(t, plainSecret, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tc.status, Status: tc.phrase, Request: r,
					Header: http.Header{"Set-Cookie": {"session=" + sentToken}, "Location": {"https://elsewhere.example/"}},
					Body:   io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			}))
			require.EqualError(t, err, "OAuth token endpoint failure: "+tc.want)
		})
	}
}

// countingBody is a response body of size bytes that counts what is read.
type countingBody struct {
	prefix *strings.Reader
	left   int64
	read   atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	if b.prefix.Len() > 0 {
		n, err := b.prefix.Read(p)
		b.read.Add(int64(n))
		return n, err
	}
	if b.left == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), b.left))
	for i := range p[:n] {
		p[i] = ' '
	}
	b.left -= int64(n)
	b.read.Add(int64(n))
	return n, nil
}

func (b *countingBody) Close() error { return nil }

func TestExchangeCodeResponseSize(t *testing.T) {
	t.Parallel()

	const (
		limit  = 1 << 20
		answer = `{"access_token":"at","error":"invalid_grant"}`
	)
	tests := map[string]struct {
		status int
		size   int64
		want   string // text of the failure; empty for a token
		is     error
	}{
		"success, exactly 1 MiB":     {status: 200, size: limit},
		"success, 1 MiB and a byte":  {status: 200, size: limit + 1, is: oauthcore.ErrBackchannelResponseTooLarge},
		"success, 64 MiB":            {status: 200, size: 64 << 20, is: oauthcore.ErrBackchannelResponseTooLarge},
		"failure, 64 MiB":            {status: 400, size: 64 << 20, want: "OAuth token endpoint failure: Status: 400 Bad Request;Headers: ;Body: ;"},
		"failure of ordinary length": {status: 400, size: 1000, want: `OAuth token endpoint failure: Status: 400 Bad Request;Headers: ;Body: {"error":"invalid_grant"};`},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			body := &countingBody{prefix: strings.NewReader(answer), left: tc.size - int64(len(answer))}
			response, err := exchangeWith(t, plainSecret, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: body, Request: r}, nil
			}))
			assert.LessOrEqual(t, body.read.Load(), int64(limit+1), "bytes read")
			switch {
			case tc.is != nil:
				require.ErrorIs(t, err, tc.is)
			case tc.want != "":
				require.EqualError(t, err, tc.want)
			default:
				require.NoError(t, err)
				assert.Len(t, response, limit)
			}
		})
	}
}
