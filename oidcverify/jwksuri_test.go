// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package oidcverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// Every way to write an address that a request can be made to is accepted.
func TestVerifyWithEveryUsableJWKSURI(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	set := publicSetFor(t, env.privKey, env.kid)
	// An address without a host name may lead to either loopback address.
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(set)
	}))
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	token := env.signToken(t, nil)
	for _, uri := range []string{
		"http://127.0.0.1:PORT/jwks",
		"HTTP://127.0.0.1:PORT/jwks",
		"http://:PORT/jwks",
		"http://:PORT",
		"http://localhost:PORT/jwks",
		"http://user:password@127.0.0.1:PORT/jwks",
		"http://127.0.0.1:PORT/jwks?p=b2c_1_signin",
		"http://127.0.0.1:PORT/jwks#keys",
	} {
		t.Run(strings.ReplaceAll(uri, "/", "|"), func(t *testing.T) {
			t.Parallel()
			expectVerified(t, env.newVerifier(t, ProviderConfig{JWKSURI: strings.Replace(uri, "PORT", port, 1)}), token)
		})
	}
}

// Schemes beyond http and https are left to http.DefaultTransport, which a host
// may have taught them.
func TestNewVerifierLeavesOtherSchemesAlone(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	env.newVerifier(t, ProviderConfig{JWKSURI: "custom:///jwks"})
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(r *http.Request, status int, body, location string) (*http.Response, error) {
	header := http.Header{}
	if location != "" {
		header.Set("Location", location)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// A failed fetch is reported without what may be secret in an address, whoever
// wrote it into the error and in whatever way, and still gives access to its
// cause.
func TestJWKSErrorsHideTheSecretsOfAddresses(t *testing.T) {
	t.Parallel()

	errRefused := errors.New("connection refused")
	refuse := func(*http.Request) (*http.Response, error) { return nil, errRefused }
	status := func(r *http.Request) (*http.Response, error) {
		return answer(r, http.StatusServiceUnavailable, "", "")
	}
	noKeySet := func(r *http.Request) (*http.Response, error) { return answer(r, http.StatusOK, "<html>", "") }
	// moved redirects to location and leaves the request made there to then.
	moved := func(location string, then transportFunc) transportFunc {
		return func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "new.example.com" {
				return then(r)
			}
			return answer(r, http.StatusFound, "", location)
		}
	}
	const plain = "https://some%20one:hunter2@idp.example.com/jwks?key=s3cret"
	const elsewhere = "https://some:hunter2@new.example.com/jwks?key=s3cret&q=%22a"

	addresses := map[string]string{
		"plain":              plain,
		"double quote":       "https://some:hunter2@idp.example.com/jwks?q=\"a\"&key=s3cret",
		"backslash":          "https://some:hunter2@idp.example.com/jwks?q=a\\b&key=s3cret",
		"no-break space":     "https://some:hunter2@idp.example.com/jwks?q=a\xc2\xa0b&key=s3cret",
		"invalid UTF-8":      "https://some:hunter2@idp.example.com/jwks?q=a\xffb&key=s3cret",
		"space":              "https://some:hunter2@idp.example.com/jwks?q=a b&key=s3cret",
		"empty port":         "https://some:hunter2@idp.example.com:/jwks?key=s3cret",
		"at sign":            "https://some:hunter2@s3cret@idp.example.com/jwks",
		"user only":          "https://hunter2@idp.example.com/jwks",
		"escaped password":   "https://some:hunter2%21@idp.example.com/jwks",
		"escaped user":       "https://%2Fsome%3F:hunter2@idp.example.com/jwks?key=s3cret",
		"fragment":           "https://idp.example.com/jwks#s3cret",
		"upper case scheme":  "HTTPS://some:hunter2@idp.example.com/jwks?key=s3cret",
		"path to be escaped": "https://some:hunter2@idp.example.com/jwks/a b?key=s3cret",
		"no path":            "https://some:hunter2@idp.example.com?key=s3cret",
	}
	type failure struct {
		uri       string
		transport transportFunc
		want      []string
		cause     error
	}
	// says is a transport of the host that names the address in its error.
	says := func(format string, address func(*url.URL) string) transportFunc {
		return func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf(format, address(r.URL))
		}
	}
	tests := map[string]failure{
		"redirect to quotes":                          {plain, moved(`https://some:hunter2@new.example.com/jwks?q="a"&key=s3cret`, noKeySet), []string{"new.example.com/jwks", "parse"}, nil},
		"reason after a redirect":                     {plain, moved("https://some:hunter2@new.example.com/jwks?q=a b&key=s3cret", says("proxy: GET %s failed", (*url.URL).String)), []string{"new.example.com/jwks", "failed"}, nil},
		"reason with it redacted":                     {addresses["space"], says("proxy: GET %s failed", (*url.URL).Redacted), []string{"failed"}, nil},
		"redirect, then refused":                      {plain, moved(elsewhere, refuse), []string{"new.example.com/jwks", "refused"}, errRefused},
		"redirect, then a status":                     {plain, moved(elsewhere, status), []string{"503"}, nil},
		"redirect, then no key set":                   {plain, moved(elsewhere, noKeySet), []string{"new.example.com/jwks", "parse"}, nil},
		"redirect to http":                            {plain, moved("http://some:hunter2@new.example.com/jwks?key=s3cret", refuse), []string{"new.example.com/jwks", "not allowed"}, nil},
		"redirect to a broken place":                  {plain, moved("https://some:hunter2@new.example.com:x/jwks?key=s3cret", refuse), []string{"Location"}, nil},
		"redirect to a broken place without a scheme": {plain, moved("//some:hunter2@new.example.com:x/jwks?key=s3cret", refuse), []string{"Location"}, nil},
		"redirect without end": {plain, moved(elsewhere, func(r *http.Request) (*http.Response, error) {
			return answer(r, http.StatusFound, "", "/again?key=s3cret")
		}), []string{"/again", "redirects"}, nil},
		"reason with the address":   {plain, says("proxy: GET %s failed", (*url.URL).String), []string{"idp.example.com/jwks", "failed"}, nil},
		"reason with a spaced one":  {addresses["space"], says("proxy: GET %s failed", (*url.URL).String), []string{"failed"}, nil},
		"reason with a quote in it": {addresses["double quote"], says("proxy: GET %s failed", (*url.URL).String), []string{"failed"}, nil},
		"reason with it escaped": {addresses["double quote"], says("proxy: GET %s failed", func(u *url.URL) string {
			return strings.Trim(strconv.Quote(u.String()), "\"")
		}), []string{"failed"}, nil},
		"reason with another address": {plain, func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial proxy http://some:hunter2@proxy.example.com:3128?key=s3cret refused")
		}, []string{"proxy.example.com:3128", "refused"}, nil},
		"reason with a colon after the address": {plain, func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial proxy http://some:hunter2@proxy.example.com:3128: refused")
		}, []string{"proxy.example.com:3128: refused"}, nil},
		"reason with an address without a scheme": {plain, func(*http.Request) (*http.Response, error) {
			return nil, errors.New("invalid proxy address \"some:hunter2@s3cret@proxy.example.com:x\"")
		}, []string{"invalid proxy address"}, nil},
		"reason with slashes behind an address without a scheme": {plain, func(*http.Request) (*http.Response, error) {
			return nil, errors.New("invalid proxy address \"some:hunter2@proxy.example.com//x\"")
		}, []string{"invalid proxy address"}, nil},
	}
	for name, uri := range addresses {
		tests["refused, "+name] = failure{uri, refuse, []string{"idp.example.com", "refused"}, errRefused}
		tests["503, "+name] = failure{uri, status, []string{"idp.example.com", "503"}, nil}
		tests["no key set, "+name] = failure{uri, noKeySet, []string{"idp.example.com", "parse"}, nil}
	}
	// Addresses a provider wrote wrongly, so that the user information is not
	// where it belongs or the address cannot be parsed.
	for _, location := range []string{
		"https://some:hunter2/s3cret@new.example.com/x",
		"https://some:hunter2?s3cret@new.example.com/x",
		"https://some:hunter2#s3cret@new.example.com/x",
		"https://some:hunter2%zz@new.example.com/x",
		"https://some:hunter2 s3cret@new.example.com/x",
		"https://[some]hunter2/s3cret@new.example.com/x",
		"//some:hunter2/s3cret@new.example.com/x",
		"https:/some:hunter2@new.example.com/x",
		"https:/some:hunter2/s3cret@new.example.com/x",
		"https:/some:hunter2?s3cret@new.example.com/x",
		"https:/some:hunter2#s3cret@new.example.com/x",
		"https:///some:hunter2@new.example.com/x",
		"https:some:hunter2@new.example.com/x",
		"https:some:hunter2/s3cret@new.example.com/x",
		"https:some:hunter2?s3cret@new.example.com/x",
		"https//some:hunter2@new.example.com/x",
		"https//some:hunter2?s3cret@new.example.com/x",
		"some:hunter2@new.example.com/x",
		"some:hunter2//s3cret@new.example.com/x",
		"/some:hunter2@new.example.com/x",
		"/some:hunter2?s3cret@new.example.com/x",
		"/some/hunter2@new.example.com/x",
		`https:\\some:hunter2@new.example.com/x`,
		"https%3A%2F%2Fsome%3Ahunter2%40new.example.com%2Fx%3Fkey%3Ds3cret",
		"https%253A%252F%252Fsome%253Ahunter2%2540new.example.com%252Fx",
	} {
		for answered, then := range map[string]transportFunc{"refused": refuse, "503": status, "no key set": noKeySet} {
			tests["redirect to "+strings.ReplaceAll(location, "/", "|")+", "+answered] = failure{plain, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/jwks" {
					return then(r)
				}
				return answer(r, http.StatusFound, "", location)
			}, nil, nil}
		}
	}

	env := newTestEnv(t)
	token := env.signToken(t, nil)
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := ProviderConfig{Issuer: testIssuer, Audience: testAudience, JWKSURI: tc.uri}
			v, err := newVerifier(context.Background(), cfg, env.clock, &http.Client{Transport: tc.transport})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = v.(io.Closer).Close() })
			_, err = v.Verify(context.Background(), token)
			if !errors.Is(err, ErrKeysUnavailable) {
				t.Fatalf("Verify = %v, want ErrKeysUnavailable", err)
			}
			expectNoSecrets(t, err)
			for _, useful := range tc.want {
				if !strings.Contains(err.Error(), useful) {
					t.Errorf("error %q does not contain %q", err, useful)
				}
			}
			if tc.cause != nil {
				if urlErr := (*url.Error)(nil); !errors.Is(err, tc.cause) || !errors.As(err, &urlErr) {
					t.Errorf("error %v does not wrap its cause and the *url.Error", err)
				}
			}
		})
	}
}

// What helps to find a fault stays: an address that is written correctly keeps its
// host and path, one that cannot be parsed at least its scheme.
func TestBareAddress(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]string{
		"https://idp.example.com/jwks":                      "https://idp.example.com/jwks",
		"https://idp.example.com:8443/a//b:c/":              "https://idp.example.com:8443/a//b:c/",
		"https://some:hunter2@idp.example.com/jwks?key=a#b": "https://idp.example.com/jwks",
		"https://idp.example.com/jwks?mail=a@example.com":   "https://idp.example.com/jwks",
		"https://idp.example.com/@tenant/jwks":              "https://idp.example.com/@tenant/jwks",
		"https://idp.example.com/a%20b/jwks":                "https://idp.example.com/a%20b/jwks",
		"http://some@[::1]:8080/jwks":                       "http://[::1]:8080/jwks",
		"//some:hunter2@idp.example.com/jwks":               "//idp.example.com/jwks",
		"custom:///jwks":                                    "custom:///jwks",
		"/again?key=s3cret":                                 "/again",
		"https://idp.example.com/some:hunter2@h/x":          "https://idp.example.com/...@h/x",
		"https://some:hunter2/s3cret@idp.example.com/x":     "https://...",
		"https:/some:hunter2@idp.example.com/x":             "https:/...",
		"https:///some:hunter2@idp.example.com/x":           "https://...",
		"some:hunter2@idp.example.com//x":                   "...",
	} {
		if got := bareAddress(address); got != want {
			t.Errorf("bareAddress(%q) = %q, want %q", address, got, want)
		}
	}
}

func expectNoSecrets(t *testing.T, err error) {
	t.Helper()
	for _, secret := range []string{"some", "hunter2", "s3cret"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q contains %q", err, secret)
		}
	}
}

// endingContext ends when it has been asked for Done often enough.
type endingContext struct {
	context.Context
	cancel context.CancelFunc
	left   atomic.Int64
}

func (c *endingContext) Done() <-chan struct{} {
	if c.left.Add(-1) == 0 {
		c.cancel()
	}
	return c.Context.Done()
}

// The errors of the construction are no different, whichever step the end of the
// context interrupts.
func TestNewVerifierErrorsHideTheSecretsOfTheAddress(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	cfg := ProviderConfig{Issuer: testIssuer, Audience: testAudience, JWKSURI: "https://some:hunter2@idp.example.com/jwks?key=s3cret"}
	refuse := transportFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	named := false
	for steps := range int64(20) {
		inner, cancel := context.WithCancel(context.Background())
		ctx := &endingContext{Context: inner, cancel: cancel}
		ctx.left.Store(steps + 1)
		v, err := newVerifier(ctx, cfg, env.clock, &http.Client{Transport: refuse})
		cancel()
		if err == nil {
			_ = v.(io.Closer).Close()
			continue
		}
		expectNoSecrets(t, err)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("newVerifier = %v, want context.Canceled", err)
		}
		named = named || strings.Contains(err.Error(), "idp.example.com/jwks")
	}
	if !named {
		t.Error("no error named the address, so the test showed nothing")
	}
}
