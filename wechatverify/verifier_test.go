// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAppID  = "wxappid-under-test"
	testSecret = "s3cr3t-value-that-must-never-surface"
	testCode   = "code-under-test"

	exchangePath = "/sns/oauth2/access_token"
)

// Response payloads reproduced from the provider's documented shapes. They are
// held in source so the suite needs no network and no external file.
const (
	fixtureSuccessWithUnionID = `{"access_token":"AT","expires_in":7200,` +
		`"refresh_token":"RT","openid":"OPENID-1","scope":"snsapi_userinfo","unionid":"UNIONID-1"}`

	fixtureSuccessOpenIDOnly = `{"access_token":"AT","expires_in":7200,` +
		`"refresh_token":"RT","openid":"OPENID-2","scope":"snsapi_userinfo"}`

	fixtureSuccessNoIdentifier = `{"access_token":"AT","expires_in":7200,"scope":"snsapi_userinfo"}`

	fixtureSuccessUnionIDOnly = `{"access_token":"AT","expires_in":7200,` +
		`"scope":"snsapi_userinfo","unionid":"UNIONID-3"}`

	fixtureCodeAlreadyUsed = `{"errcode":40163,"errmsg":"code been used, hints: [ req_id: xyz ]"}`
	fixtureCodeExpired     = `{"errcode":40029,"errmsg":"invalid code, hints: [ code expired ]"}`
	fixtureCodeInvalid     = `{"errcode":40029,"errmsg":"invalid code"}`
	fixtureSecretMismatch  = `{"errcode":40125,"errmsg":"invalid appsecret"}`
	fixtureCredsMismatch   = `{"errcode":40001,"errmsg":"invalid credential"}`
	fixtureSystemBusy      = `{"errcode":-1,"errmsg":"system error"}`
	fixtureRateLimited     = `{"errcode":45011,"errmsg":"api freq out of limit"}`
	fixtureUnknownCode     = `{"errcode":99999,"errmsg":"something new"}`

	fixtureMalformedBody = `<html><body>gateway says no</body></html>`
)

// recordedRequest captures what the stub actually received, so the request
// shape can be asserted rather than assumed. The handler runs on the server's
// own goroutine, so the fields are guarded rather than left to the ordering the
// HTTP round trip happens to provide.
type recordedRequest struct {
	mu    sync.Mutex
	path  string
	query url.Values
}

func (r *recordedRequest) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.path = req.URL.Path
	r.query = req.URL.Query()
}

func (r *recordedRequest) snapshot() (string, url.Values) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.path, r.query
}

func newStubServer(t *testing.T, status int, body string) (*httptest.Server, *recordedRequest) {
	t.Helper()

	rec := &recordedRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		// The provider serves JSON under a text/plain content type; the stub
		// reproduces that so a content-type dependency would be caught here.
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	return srv, rec
}

func newTestVerifier(t *testing.T, endpoint string) Verifier {
	t.Helper()

	v, err := NewVerifier(Config{
		AppID:     testAppID,
		AppSecret: testSecret,
		Endpoint:  endpoint,
	})
	if err != nil {
		t.Fatalf("NewVerifier returned an unexpected error: %v", err)
	}
	return v
}

func TestVerifyExchangeOutcomes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		status          int
		body            string
		wantErr         error
		wantVendorCode  int
		wantSubject     string
		wantSource      SubjectSource
		wantUnionID     string
		wantOpenID      string
		wantScope       string
		wantVendorError bool
		// wantMisconfigured states whether ErrMisconfigured must hold. It
		// is checked for every vendor error, so a credential code that
		// starts matching it fails as loudly as a configuration code that
		// stops.
		wantMisconfigured bool
	}{
		"cross application identifier present": {
			status:      http.StatusOK,
			body:        fixtureSuccessWithUnionID,
			wantSubject: "UNIONID-1",
			wantSource:  SubjectFromUnionID,
			wantUnionID: "UNIONID-1",
			wantOpenID:  "OPENID-1",
			wantScope:   "snsapi_userinfo",
		},
		"per application identifier only is a degraded success": {
			status:      http.StatusOK,
			body:        fixtureSuccessOpenIDOnly,
			wantSubject: "OPENID-2",
			wantSource:  SubjectFromOpenID,
			wantUnionID: "",
			wantOpenID:  "OPENID-2",
			wantScope:   "snsapi_userinfo",
		},
		"code already used": {
			status:          http.StatusOK,
			body:            fixtureCodeAlreadyUsed,
			wantErr:         ErrInvalidCredential,
			wantVendorCode:  40163,
			wantVendorError: true,
		},
		"code expired": {
			status:          http.StatusOK,
			body:            fixtureCodeExpired,
			wantErr:         ErrInvalidCredential,
			wantVendorCode:  40029,
			wantVendorError: true,
		},
		"code invalid": {
			status:          http.StatusOK,
			body:            fixtureCodeInvalid,
			wantErr:         ErrInvalidCredential,
			wantVendorCode:  40029,
			wantVendorError: true,
		},
		"application secret does not match": {
			status:            http.StatusOK,
			body:              fixtureSecretMismatch,
			wantErr:           ErrInvalidCredential,
			wantVendorCode:    40125,
			wantVendorError:   true,
			wantMisconfigured: true,
		},
		"credential pair does not match": {
			status:            http.StatusOK,
			body:              fixtureCredsMismatch,
			wantErr:           ErrInvalidCredential,
			wantVendorCode:    40001,
			wantVendorError:   true,
			wantMisconfigured: true,
		},
		"provider busy is retryable": {
			status:          http.StatusOK,
			body:            fixtureSystemBusy,
			wantErr:         ErrRetryable,
			wantVendorCode:  -1,
			wantVendorError: true,
		},
		"rate limited is retryable": {
			status:          http.StatusOK,
			body:            fixtureRateLimited,
			wantErr:         ErrRetryable,
			wantVendorCode:  45011,
			wantVendorError: true,
		},
		"application id does not match": {
			status:            http.StatusOK,
			body:              `{"errcode":40013,"errmsg":"invalid appid"}`,
			wantErr:           ErrInvalidCredential,
			wantVendorCode:    40013,
			wantVendorError:   true,
			wantMisconfigured: true,
		},
		"code missing": {
			status:          http.StatusOK,
			body:            `{"errcode":41008,"errmsg":"missing code"}`,
			wantErr:         ErrInvalidCredential,
			wantVendorCode:  41008,
			wantVendorError: true,
		},
		"unrecognised code fails closed": {
			status:          http.StatusOK,
			body:            fixtureUnknownCode,
			wantErr:         ErrInvalidCredential,
			wantVendorCode:  99999,
			wantVendorError: true,
		},
		"body is not decodable": {
			status:  http.StatusOK,
			body:    fixtureMalformedBody,
			wantErr: ErrMalformedResponse,
		},
		"success without any identifier": {
			status:  http.StatusOK,
			body:    fixtureSuccessNoIdentifier,
			wantErr: ErrMalformedResponse,
		},
		"upstream server error is retryable": {
			status:  http.StatusBadGateway,
			body:    "upstream unavailable",
			wantErr: ErrRetryable,
		},
		"unexpected client status is malformed": {
			status:  http.StatusForbidden,
			body:    "forbidden",
			wantErr: ErrMalformedResponse,
		},
		// A gateway-level rate limit is the same transient condition the
		// vendor signals with errcode 45011, and is classified to match.
		"gateway rate limit is retryable": {
			status:  http.StatusTooManyRequests,
			body:    "slow down",
			wantErr: ErrRetryable,
		},
		"gateway request timeout is retryable": {
			status:  http.StatusRequestTimeout,
			body:    "took too long",
			wantErr: ErrRetryable,
		},
		// The per-application identifier is present in every successful
		// response; without it the shape is not understood, and an identity
		// is not issued from it even when the cross-application identifier
		// did arrive.
		"success carrying only the cross-application identifier": {
			status:  http.StatusOK,
			body:    fixtureSuccessUnionIDOnly,
			wantErr: ErrMalformedResponse,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, rec := newStubServer(t, tc.status, tc.body)
			v := newTestVerifier(t, srv.URL+exchangePath)

			identity, err := v.Verify(context.Background(), testCode)

			// The exchange must always hit the mobile-app endpoint with the
			// full parameter set — this pins the endpoint choice down.
			path, query := rec.snapshot()
			if path != exchangePath {
				t.Errorf("request path = %q, want %q", path, exchangePath)
			}
			if got := query.Get("appid"); got != testAppID {
				t.Errorf("appid parameter = %q, want %q", got, testAppID)
			}
			if got := query.Get("secret"); got != testSecret {
				t.Errorf("secret parameter = %q, want %q", got, testSecret)
			}
			if got := query.Get("code"); got != testCode {
				t.Errorf("code parameter = %q, want %q", got, testCode)
			}
			if got := query.Get("grant_type"); got != "authorization_code" {
				t.Errorf("grant_type parameter = %q, want %q", got, "authorization_code")
			}

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Verify error = %v, want category %v", err, tc.wantErr)
				}
				if identity != nil {
					t.Errorf("Verify returned an identity alongside an error: %+v", identity)
				}
				if strings.Contains(err.Error(), testSecret) {
					t.Errorf("error text leaked the application secret: %v", err)
				}
				if tc.wantVendorError {
					var ve *VendorError
					if !errors.As(err, &ve) {
						t.Fatalf("Verify error = %v, want a *VendorError", err)
					}
					if ve.Code != tc.wantVendorCode {
						t.Errorf("VendorError.Code = %d, want %d", ve.Code, tc.wantVendorCode)
					}
					if ve.Msg == "" {
						t.Error("VendorError.Msg is empty, want the provider message preserved")
					}
					if got := errors.Is(err, ErrMisconfigured); got != tc.wantMisconfigured {
						t.Errorf("errors.Is(err, ErrMisconfigured) = %v, want %v", got, tc.wantMisconfigured)
					}
				}
				return
			}

			if err != nil {
				t.Fatalf("Verify returned an unexpected error: %v", err)
			}
			if identity.Subject != tc.wantSubject {
				t.Errorf("Subject = %q, want %q", identity.Subject, tc.wantSubject)
			}
			if identity.SubjectSource != tc.wantSource {
				t.Errorf("SubjectSource = %q, want %q", identity.SubjectSource, tc.wantSource)
			}
			if identity.UnionID != tc.wantUnionID {
				t.Errorf("UnionID = %q, want %q", identity.UnionID, tc.wantUnionID)
			}
			if identity.OpenID != tc.wantOpenID {
				t.Errorf("OpenID = %q, want %q", identity.OpenID, tc.wantOpenID)
			}
			if identity.Scope != tc.wantScope {
				t.Errorf("Scope = %q, want %q", identity.Scope, tc.wantScope)
			}
		})
	}
}

func TestVerifyTransportFailureIsRetryableAndRedacted(t *testing.T) {
	t.Parallel()

	// A server that is shut down before use gives a deterministic transport
	// failure without depending on the outside network.
	srv, _ := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
	endpoint := srv.URL + exchangePath
	srv.Close()

	v := newTestVerifier(t, endpoint)

	identity, err := v.Verify(context.Background(), testCode)
	if identity != nil {
		t.Errorf("Verify returned an identity for a failed transport: %+v", identity)
	}
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrRetryable)
	}
	// The transport error embeds the request URL, secret included. This is the
	// path most likely to leak, so it is asserted on its own.
	if strings.Contains(err.Error(), testSecret) {
		t.Errorf("transport error leaked the application secret: %v", err)
	}
	if !strings.Contains(err.Error(), redactionPlaceholder) {
		t.Errorf("transport error did not mark the redaction: %v", err)
	}
}

func TestVerifyMalformedBodyIsTruncatedAndRedacted(t *testing.T) {
	t.Parallel()

	// A body that echoes the request URL back is the shape that would smuggle
	// the secret out through an undecodable response.
	echoed := "gateway error for request with secret=" + testSecret + " " +
		strings.Repeat("x", 2*maxErrorBodyBytes)
	srv, _ := newStubServer(t, http.StatusOK, echoed)
	v := newTestVerifier(t, srv.URL+exchangePath)

	_, err := v.Verify(context.Background(), testCode)
	if !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrMalformedResponse)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Errorf("malformed-response error leaked the application secret: %v", err)
	}
	// The echoed body alone is 2*maxErrorBodyBytes; anything approaching that
	// means the cut did not happen. The allowance over maxErrorBodyBytes
	// covers this package's own message prefix and the truncation marker, and
	// is deliberately tight enough that widening the cut fails here.
	const allowance = 128
	if len(err.Error()) > maxErrorBodyBytes+allowance {
		t.Errorf("malformed-response error is %d bytes, want the body truncated to %d plus a short prefix",
			len(err.Error()), maxErrorBodyBytes)
	}
}

// TestVerifyRedactsSecretSplitByTruncation pins the order of redaction and
// truncation. Redacting the already-cut text lets a secret straddling the cut
// survive as a prefix, which narrows the search space for whoever reads the
// log.
func TestVerifyRedactsSecretSplitByTruncation(t *testing.T) {
	t.Parallel()

	// Place the secret so that the cut falls inside it.
	padding := strings.Repeat("y", maxErrorBodyBytes-len(testSecret)/2)
	echoed := padding + testSecret + strings.Repeat("z", maxErrorBodyBytes)
	srv, _ := newStubServer(t, http.StatusOK, echoed)
	v := newTestVerifier(t, srv.URL+exchangePath)

	_, err := v.Verify(context.Background(), testCode)
	if !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrMalformedResponse)
	}

	// Any run of the secret's leading characters is a leak, not just the whole
	// value. Half of it is already enough to be worth withholding.
	if prefix := testSecret[:len(testSecret)/2]; strings.Contains(err.Error(), prefix) {
		t.Errorf("error leaked a secret prefix across the truncation boundary: %v", err)
	}
}

// TestVerifyRedactsQueryEncodedSecret covers the form the secret actually takes
// in a transport error. The request URL is query-encoded, so a secret holding
// any character the encoder escapes appears there in a form that does not match
// the configured value.
func TestVerifyRedactsQueryEncodedSecret(t *testing.T) {
	t.Parallel()

	const awkwardSecret = "ab+cd/ef=gh&ij kl"

	srv, _ := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
	endpoint := srv.URL + exchangePath
	// Closing the server makes the exchange fail at the transport, which is
	// the path whose *url.Error embeds the full URL.
	srv.Close()

	v, err := NewVerifier(Config{AppID: testAppID, AppSecret: awkwardSecret, Endpoint: endpoint})
	if err != nil {
		t.Fatalf("NewVerifier returned an unexpected error: %v", err)
	}

	_, err = v.Verify(context.Background(), testCode)
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrRetryable)
	}
	if strings.Contains(err.Error(), awkwardSecret) {
		t.Errorf("transport error leaked the secret verbatim: %v", err)
	}
	if encoded := url.QueryEscape(awkwardSecret); strings.Contains(err.Error(), encoded) {
		t.Errorf("transport error leaked the query-encoded secret: %v", err)
	}
	// A fragment is a leak too: the encoded form is escaped piecewise, so an
	// unescaped run would survive a redaction that only matched the whole.
	if strings.Contains(err.Error(), "ab%2Bcd") {
		t.Errorf("transport error leaked an encoded secret fragment: %v", err)
	}
}

// TestConfigNeverSerialisesTheSecret covers the encoders a consumer reaches for
// when it records its own configuration. String only governs the fmt verbs.
func TestConfigNeverSerialisesTheSecret(t *testing.T) {
	t.Parallel()

	cfg := Config{AppID: testAppID, AppSecret: testSecret, Endpoint: DefaultEndpoint}

	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal returned an unexpected error: %v", err)
	}
	if strings.Contains(string(encoded), testSecret) {
		t.Errorf("json.Marshal leaked the secret: %s", encoded)
	}
	if !strings.Contains(string(encoded), redactionPlaceholder) {
		t.Errorf("json.Marshal dropped the secret silently, want it marked: %s", encoded)
	}

	// The same Config nested inside a larger value must stay redacted.
	nested, err := json.Marshal(struct{ WeChat Config }{WeChat: cfg})
	if err != nil {
		t.Fatalf("json.Marshal of the nested value returned an unexpected error: %v", err)
	}
	if strings.Contains(string(nested), testSecret) {
		t.Errorf("json.Marshal leaked the secret from a nested value: %s", nested)
	}

	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("configured", "cfg", cfg)
	if strings.Contains(buf.String(), testSecret) {
		t.Errorf("structured logging leaked the secret: %s", buf.String())
	}

	// Decoding is untouched, so a configuration can still be read from JSON.
	var decoded Config
	if err := json.Unmarshal([]byte(`{"AppID":"a","AppSecret":"b"}`), &decoded); err != nil {
		t.Fatalf("json.Unmarshal returned an unexpected error: %v", err)
	}
	if decoded.AppSecret != "b" {
		t.Errorf("decoded AppSecret = %q, want the value to survive decoding", decoded.AppSecret)
	}
}

func TestVerifyRefusesEmptyCode(t *testing.T) {
	t.Parallel()

	srv, rec := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
	v := newTestVerifier(t, srv.URL+exchangePath)

	_, err := v.Verify(context.Background(), "")
	if !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrInvalidCredential)
	}
	// The point of the guard is that the secret never goes out for an exchange
	// whose outcome is already known.
	if path, _ := rec.snapshot(); path != "" {
		t.Errorf("an empty code still reached the provider at %q", path)
	}
}

func TestVerifyPreservesContextSentinels(t *testing.T) {
	t.Parallel()

	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()

		srv, _ := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
		v := newTestVerifier(t, srv.URL+exchangePath)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := v.Verify(ctx, testCode)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Verify error = %v, want it to unwrap to context.Canceled", err)
		}
		// A withdrawn request must not be advertised as worth retrying.
		if errors.Is(err, ErrRetryable) {
			t.Errorf("a cancelled exchange was classified retryable: %v", err)
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Errorf("cancellation error leaked the application secret: %v", err)
		}
	})

	t.Run("deadline exceeded", func(t *testing.T) {
		t.Parallel()

		// A server that never answers, so the deadline is what ends the call.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		t.Cleanup(srv.Close)
		v := newTestVerifier(t, srv.URL+exchangePath)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		t.Cleanup(cancel)

		_, err := v.Verify(ctx, testCode)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Verify error = %v, want it to unwrap to context.DeadlineExceeded", err)
		}
		// An expired deadline may well clear on a second attempt.
		if !errors.Is(err, ErrRetryable) {
			t.Errorf("an expired deadline was not classified retryable: %v", err)
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Errorf("deadline error leaked the application secret: %v", err)
		}
	})
}

func TestNewVerifierRefusesUnusableEndpoint(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"endpoint carrying a query string": "https://example.test/exchange?tenant=a",
		"endpoint with a foreign scheme":   "file:///etc/passwd",
		"endpoint with no scheme":          "example.test/exchange",
		"endpoint with no host":            "https:///exchange",
	}

	for name, endpoint := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := NewVerifier(Config{
				AppID:     testAppID,
				AppSecret: testSecret,
				Endpoint:  endpoint,
			})
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("NewVerifier error = %v, want category %v", err, ErrUnavailable)
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Errorf("construction error leaked the application secret: %v", err)
			}
		})
	}

	t.Run("plain http is accepted for a local test server", func(t *testing.T) {
		t.Parallel()

		if _, err := NewVerifier(Config{
			AppID:     testAppID,
			AppSecret: testSecret,
			Endpoint:  "http://127.0.0.1:1/sns/oauth2/access_token",
		}); err != nil {
			t.Fatalf("NewVerifier rejected a plain-http endpoint: %v", err)
		}
	})
}

func TestNewVerifierNormalisesNonPositiveTimeout(t *testing.T) {
	t.Parallel()

	for name, timeout := range map[string]time.Duration{
		"zero":     0,
		"negative": -5 * time.Second,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(Config{
				AppID:     testAppID,
				AppSecret: testSecret,
				Timeout:   timeout,
			})
			if err != nil {
				t.Fatalf("NewVerifier returned an unexpected error: %v", err)
			}
			// A negative timeout would expire every request the moment it
			// started, turning every login into a retryable failure.
			if got := v.(*verifier).client.Timeout; got != defaultTimeout {
				t.Errorf("client timeout = %v, want %v", got, defaultTimeout)
			}
		})
	}
}

// TestVerifyDoesNotFollowRedirects covers the header a followed redirect adds:
// the previous URL, secret and all, travels to the new host as the Referer.
func TestVerifyDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()

	var referer string
	var followed bool
	var mu sync.Mutex

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		followed = true
		referer = r.Header.Get("Referer")
		mu.Unlock()
		_, _ = io.WriteString(w, fixtureSuccessWithUnionID)
	}))
	t.Cleanup(target.Close)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+exchangePath, http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	v := newTestVerifier(t, srv.URL+exchangePath)

	_, err := v.Verify(context.Background(), testCode)
	if !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrMalformedResponse)
	}

	mu.Lock()
	defer mu.Unlock()
	if followed {
		t.Errorf("the redirect was followed; the target saw Referer %q", referer)
	}
}

func TestNewVerifierRefusesMissingCredentials(t *testing.T) {
	t.Parallel()

	cases := map[string]Config{
		"no application id":                {AppSecret: testSecret},
		"no application secret":            {AppID: testAppID},
		"neither identifier nor secret":    {},
		"endpoint set but no credentials":  {Endpoint: "https://example.test/exchange"},
		"client set but no credentials":    {HTTPClient: &http.Client{}},
		"timeout set but no credentials":   {Timeout: time.Second},
		"application id set but no secret": {AppID: testAppID, Endpoint: "https://example.test/exchange"},
	}

	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(cfg)
			if v != nil {
				t.Errorf("NewVerifier returned a verifier for an incomplete configuration")
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("NewVerifier error = %v, want category %v", err, ErrUnavailable)
			}
			// Several of these configurations carry a real secret, so the
			// construction failure is a path the secret could leave by.
			if strings.Contains(err.Error(), testSecret) {
				t.Errorf("construction error leaked the application secret: %v", err)
			}
		})
	}
}

func TestNewVerifierAppliesDefaults(t *testing.T) {
	t.Parallel()

	v, err := NewVerifier(Config{AppID: testAppID, AppSecret: testSecret})
	if err != nil {
		t.Fatalf("NewVerifier returned an unexpected error: %v", err)
	}

	impl, ok := v.(*verifier)
	if !ok {
		t.Fatalf("NewVerifier returned %T, want the package's own verifier type", v)
	}
	if impl.endpoint != DefaultEndpoint {
		t.Errorf("endpoint = %q, want %q", impl.endpoint, DefaultEndpoint)
	}
	if impl.client == nil {
		t.Fatal("client is nil, want a bounded client")
	}
	if impl.client.Timeout != defaultTimeout {
		t.Errorf("client timeout = %v, want %v", impl.client.Timeout, defaultTimeout)
	}
}

func TestNewVerifierKeepsSuppliedClient(t *testing.T) {
	t.Parallel()

	supplied := &http.Client{Timeout: 3 * time.Second}
	v, err := NewVerifier(Config{
		AppID:      testAppID,
		AppSecret:  testSecret,
		HTTPClient: supplied,
		Timeout:    time.Minute,
	})
	if err != nil {
		t.Fatalf("NewVerifier returned an unexpected error: %v", err)
	}

	impl := v.(*verifier)
	if impl.client.Timeout != 3*time.Second {
		t.Errorf("client timeout = %v, want the one of the supplied client", impl.client.Timeout)
	}
	if supplied.Transport != nil || supplied.CheckRedirect != nil || supplied.Timeout != 3*time.Second {
		t.Error("the supplied client was changed")
	}
}

func TestRenderingNeverRevealsTheSecret(t *testing.T) {
	t.Parallel()

	cfg := Config{AppID: testAppID, AppSecret: testSecret, Endpoint: DefaultEndpoint}

	for name, rendered := range map[string]string{
		"config value":    fmt.Sprintf("%v", cfg),
		"config verbose":  fmt.Sprintf("%+v", cfg),
		"config string":   cfg.String(),
		"config pointer":  fmt.Sprintf("%v", &cfg),
		"config in slice": fmt.Sprintf("%v", []Config{cfg}),
	} {
		if strings.Contains(rendered, testSecret) {
			t.Errorf("%s leaked the application secret: %s", name, rendered)
		}
		if !strings.Contains(rendered, redactionPlaceholder) {
			t.Errorf("%s did not mark the redaction: %s", name, rendered)
		}
	}

	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatalf("NewVerifier returned an unexpected error: %v", err)
	}
	for name, rendered := range map[string]string{
		"verifier value":   fmt.Sprintf("%v", v),
		"verifier verbose": fmt.Sprintf("%+v", v),
	} {
		if strings.Contains(rendered, testSecret) {
			t.Errorf("%s leaked the application secret: %s", name, rendered)
		}
		if !strings.Contains(rendered, redactionPlaceholder) {
			t.Errorf("%s did not mark the redaction: %s", name, rendered)
		}
	}
}

func TestRedactValues(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		in     string
		values []string
		want   string
	}{
		"single occurrence": {
			in:     "https://host/path?secret=" + testSecret,
			values: []string{testSecret},
			want:   "https://host/path?secret=" + redactionPlaceholder,
		},
		"repeated occurrence": {
			in:     testSecret + " and " + testSecret,
			values: []string{testSecret},
			want:   redactionPlaceholder + " and " + redactionPlaceholder,
		},
		"no values leaves text untouched": {
			in:   "nothing to hide",
			want: "nothing to hide",
		},
		"empty values leave text untouched": {
			in:     "nothing to hide",
			values: []string{"", ""},
			want:   "nothing to hide",
		},
		"absent values leave text untouched": {
			in:     "nothing to hide",
			values: []string{testSecret, testCode},
			want:   "nothing to hide",
		},
		// The text a failed request construction would carry: the whole
		// URL, both the secret and the code in it.
		"secret and code in a request url": {
			in: "parse \"https://host/path?appid=a&code=" + url.QueryEscape("c+d/e") +
				"&secret=" + url.QueryEscape(testSecret) + "\": invalid",
			values: []string{testSecret, "c+d/e"},
			want: "parse \"https://host/path?appid=a&code=" + redactionPlaceholder +
				"&secret=" + redactionPlaceholder + "\": invalid",
		},
		"raw and encoded forms both stripped": {
			in:     "raw c+d/e encoded " + url.QueryEscape("c+d/e"),
			values: []string{"c+d/e"},
			want:   "raw " + redactionPlaceholder + " encoded " + redactionPlaceholder,
		},
		// A code inside the secret is covered by the secret's own
		// placeholder, so no part of the secret is left around it.
		"code inside the secret": {
			in:     "secret=" + testSecret + "&code=" + testSecret[2:10],
			values: []string{testSecret, testSecret[2:10]},
			want:   "secret=" + redactionPlaceholder + "&code=" + redactionPlaceholder,
		},
		// A single pass never rescans the placeholder it wrote, so a value
		// that occurs inside the placeholder cannot rewrite it.
		"value inside the placeholder": {
			in:     "secret=" + testSecret + "&code=RED",
			values: []string{testSecret, "RED"},
			want:   "secret=" + redactionPlaceholder + "&code=" + redactionPlaceholder,
		},
		"single character value": {
			in:     "secret=" + testSecret + "&code=E",
			values: []string{testSecret, "E"},
			want:   "secret=" + redactionPlaceholder + "&code=" + redactionPlaceholder,
		},
		// A code that overlaps the secret from either side neither
		// consumes part of it nor widens its placeholder: the output is
		// exactly what a code that does not match at all produces.
		"code crossing the secret's left boundary": {
			in:     "secret=" + testSecret,
			values: []string{testSecret, "t=" + testSecret[:1]},
			want:   "secret=" + redactionPlaceholder,
		},
		"code crossing the secret's right boundary": {
			in:     "secret=" + testSecret + "&x=1",
			values: []string{testSecret, testSecret[len(testSecret)-4:] + "&x"},
			want:   "secret=" + redactionPlaceholder + "&x=1",
		},
		// A code that touches the secret without overlapping it is not
		// discarded: it is merged with the secret into one placeholder, so
		// neither value shows.
		"code touching the secret's left edge": {
			in:     "x=CODEVAL" + testSecret + "&y",
			values: []string{testSecret, "CODEVAL"},
			want:   "x=" + redactionPlaceholder + "&y",
		},
		"code touching the secret's right edge": {
			in:     "x=" + testSecret + "CODEVAL&y",
			values: []string{testSecret, "CODEVAL"},
			want:   "x=" + redactionPlaceholder + "&y",
		},
		"code that is a prefix of the secret": {
			in:     "secret=" + testSecret,
			values: []string{testSecret, testSecret[:12]},
			want:   "secret=" + redactionPlaceholder,
		},
		"duplicate values": {
			in:     "x " + testCode + " y",
			values: []string{testCode, testCode},
			want:   "x " + redactionPlaceholder + " y",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var secret string
			var others []string
			if len(tc.values) > 0 {
				secret, others = tc.values[0], tc.values[1:]
			}
			if got := redactValues(tc.in, secret, others...); got != tc.want {
				t.Errorf("redactValues() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClassifyVendorCode(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		code              int
		want              error
		wantMisconfigured bool
	}{
		"code already used":     {code: codeCodeAlreadyUsed, want: ErrInvalidCredential},
		"code invalid":          {code: codeInvalidCode, want: ErrInvalidCredential},
		"application secret":    {code: codeInvalidAppSecret, want: ErrInvalidCredential, wantMisconfigured: true},
		"credential pair":       {code: codeInvalidCredsPair, want: ErrInvalidCredential, wantMisconfigured: true},
		"application id":        {code: codeInvalidAppID, want: ErrInvalidCredential, wantMisconfigured: true},
		"code missing":          {code: codeMissingCode, want: ErrInvalidCredential},
		"provider busy":         {code: codeSystemBusy, want: ErrRetryable},
		"rate limited":          {code: codeRateLimited, want: ErrRetryable},
		"unrecognised positive": {code: 99999, want: ErrInvalidCredential},
		"unrecognised negative": {code: -42, want: ErrInvalidCredential},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := newVendorError(tc.code, "msg", newRedactor("").apply)
			if !errors.Is(err, tc.want) {
				t.Errorf("code %d: errors.Is(err, %v) = false, want true", tc.code, tc.want)
			}
			if got := errors.Is(err, ErrMisconfigured); got != tc.wantMisconfigured {
				t.Errorf("code %d: errors.Is(err, ErrMisconfigured) = %v, want %v",
					tc.code, got, tc.wantMisconfigured)
			}
			var ve *VendorError
			if !errors.As(err, &ve) || ve.Code != tc.code {
				t.Errorf("code %d: errors.As did not yield the *VendorError", tc.code)
			}
		})
	}
}

// TestVerifyToleratesErrcodeDrift covers the shapes a refusal can arrive in
// when the provider's types drift: an explicit refusal must stay a refusal
// rather than be downgraded to a malformed response, and nothing that is not an
// exact zero may let an identity through.
// driftCase is one response body for TestVerifyToleratesErrcodeDrift and the
// outcome it must produce.
type driftCase struct {
	body              string
	wantErr           error
	wantVendorCode    int
	wantMsg           string
	wantMisconfigured bool
	wantSubject       string
}

func TestVerifyToleratesErrcodeDrift(t *testing.T) {
	t.Parallel()

	cases := map[string]driftCase{
		"errcode as a string": {
			body:           `{"errcode":"40029","errmsg":"invalid code"}`,
			wantErr:        ErrInvalidCredential,
			wantVendorCode: 40029,
			wantMsg:        "invalid code",
		},
		"configuration errcode as a string": {
			body:              `{"errcode":"40125","errmsg":"invalid appsecret"}`,
			wantErr:           ErrInvalidCredential,
			wantVendorCode:    40125,
			wantMsg:           "invalid appsecret",
			wantMisconfigured: true,
		},
		"negative errcode as a string": {
			body:           `{"errcode":"-1","errmsg":"system error"}`,
			wantErr:        ErrRetryable,
			wantVendorCode: -1,
			wantMsg:        "system error",
		},
		"another field drifts type": {
			body:           `{"errcode":40029,"scope":7200,"errmsg":"invalid code"}`,
			wantErr:        ErrInvalidCredential,
			wantVendorCode: 40029,
			wantMsg:        "invalid code",
		},
		"configuration errcode with another field drifting": {
			body:              `{"errcode":"40001","openid":42,"errmsg":"invalid credential"}`,
			wantErr:           ErrInvalidCredential,
			wantVendorCode:    40001,
			wantMsg:           "invalid credential",
			wantMisconfigured: true,
		},
		"errmsg is not a string": {
			body:           `{"errcode":40029,"errmsg":123}`,
			wantErr:        ErrInvalidCredential,
			wantVendorCode: 40029,
			wantMsg:        "",
		},
		"success with a field drifting type": {
			body:    `{"openid":"X","scope":7200}`,
			wantErr: ErrMalformedResponse,
		},
		"errcode zero with a field drifting type": {
			body:    `{"errcode":0,"openid":"X","scope":7200}`,
			wantErr: ErrMalformedResponse,
		},
		"errcode null is absent": {
			body:        `{"errcode":null,"openid":"OPENID-N"}`,
			wantSubject: "OPENID-N",
		},
		"errcode string zero is zero": {
			body:        `{"errcode":"0","errmsg":"ok","openid":"OPENID-Z"}`,
			wantSubject: "OPENID-Z",
		},
		"errcode number zero is zero": {
			body:        `{"errcode":0,"openid":"OPENID-0"}`,
			wantSubject: "OPENID-0",
		},
	}

	// Every one of these carries an identifier, so a decode that read any of
	// them as zero would issue an identity.
	for name, errcode := range map[string]string{
		"alphabetic string":     `"abc"`,
		"empty string":          `""`,
		"fractional number":     `40029.0`,
		"exponent number":       `4e4`,
		"overflowing number":    `99999999999999999999`,
		"overflowing string":    `"99999999999999999999"`,
		"fractional string":     `"40029.0"`,
		"exponent string":       `"4e4"`,
		"padded string":         `" 40029"`,
		"plus-signed string":    `"+40029"`,
		"object":                `{}`,
		"array":                 `[]`,
		"boolean":               `false`,
		"negative zero number":  `-0`,
		"negative zero string":  `"-0"`,
		"plus zero string":      `"+0"`,
		"zero padded string":    `"00"`,
		"zero fraction number":  `0.0`,
		"zero exponent number":  `0e0`,
		"leading zero string":   `"040029"`,
		"string with null byte": `"0\u0000"`,
	} {
		cases["errcode "+name] = driftCase{
			body:    `{"errcode":` + errcode + `,"errmsg":"x","openid":"OPENID-BAD"}`,
			wantErr: ErrMalformedResponse,
		}
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, tc.body)
			v := newTestVerifier(t, srv.URL+exchangePath)

			identity, err := v.Verify(context.Background(), testCode)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Verify returned an unexpected error: %v", err)
				}
				if identity.Subject != tc.wantSubject {
					t.Errorf("Subject = %q, want %q", identity.Subject, tc.wantSubject)
				}
				return
			}

			if identity != nil {
				t.Fatalf("Verify issued an identity for %s: %+v", tc.body, identity)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify error = %v, want category %v", err, tc.wantErr)
			}
			if got := errors.Is(err, ErrMisconfigured); got != tc.wantMisconfigured {
				t.Errorf("errors.Is(err, ErrMisconfigured) = %v, want %v", got, tc.wantMisconfigured)
			}

			var ve *VendorError
			isVendor := errors.As(err, &ve)
			if tc.wantErr == ErrMalformedResponse {
				if isVendor {
					t.Errorf("Verify error = %v, want a malformed response, not a vendor error", err)
				}
				return
			}
			if !isVendor {
				t.Fatalf("Verify error = %v, want a *VendorError", err)
			}
			if ve.Code != tc.wantVendorCode {
				t.Errorf("VendorError.Code = %d, want %d", ve.Code, tc.wantVendorCode)
			}
			if ve.Msg != tc.wantMsg {
				t.Errorf("VendorError.Msg = %q, want %q", ve.Msg, tc.wantMsg)
			}
		})
	}
}

// assertNoLeak fails when text carries a sensitive value in either the form it
// was supplied in or its query-encoded form.
func assertNoLeak(t *testing.T, text string, values ...string) {
	t.Helper()

	for _, value := range values {
		if strings.Contains(text, value) {
			t.Errorf("error text leaked %q: %s", value, text)
		}
		if encoded := url.QueryEscape(value); strings.Contains(text, encoded) {
			t.Errorf("error text leaked the encoded form %q: %s", encoded, text)
		}
	}
}

// TestVerifyTransportFailureRedactsCode covers the one-time code in the URL a
// *url.Error embeds. The code is replayable until it expires, so it is as much
// a leak as the secret.
func TestVerifyTransportFailureRedactsCode(t *testing.T) {
	t.Parallel()

	const awkwardCode = "co+de/val=ue &more-code"

	srv, _ := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
	endpoint := srv.URL + exchangePath
	srv.Close()

	v := newTestVerifier(t, endpoint)

	_, err := v.Verify(context.Background(), awkwardCode)
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrRetryable)
	}
	assertNoLeak(t, err.Error(), awkwardCode, testSecret)
	if !strings.Contains(err.Error(), redactionPlaceholder) {
		t.Errorf("transport error did not mark the redaction: %v", err)
	}
}

// TestVerifyBodyReadFailureIsRetryableAndRedacted covers a response that
// promises more bytes than it delivers.
func TestVerifyBodyReadFailureIsRetryableAndRedacted(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" +
			"Content-Length: 4096\r\n\r\n{\"errcode\":")
		_ = buf.Flush()
	}))
	t.Cleanup(srv.Close)

	v := newTestVerifier(t, srv.URL+exchangePath)

	identity, err := v.Verify(context.Background(), testCode)
	if identity != nil {
		t.Errorf("Verify returned an identity for a truncated body: %+v", identity)
	}
	if !errors.Is(err, ErrRetryable) {
		t.Fatalf("Verify error = %v, want category %v", err, ErrRetryable)
	}
	assertNoLeak(t, err.Error(), testCode, testSecret)
}

// TestVerifyRedactsCodeEchoedInBody covers a provider or gateway that quotes
// the request back in an undecodable body, including the case where the cut
// falls inside the code.
func TestVerifyRedactsCodeEchoedInBody(t *testing.T) {
	t.Parallel()

	const longCode = "echoed-code-0123456789abcdefghijklmnop"

	for name, body := range map[string]string{
		"whole body": "gateway error for code=" + longCode + " and code=" +
			url.QueryEscape(longCode),
		"across the truncation boundary": strings.Repeat("y", maxErrorBodyBytes-len(longCode)/2) +
			longCode + strings.Repeat("z", maxErrorBodyBytes),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, body)
			v := newTestVerifier(t, srv.URL+exchangePath)

			_, err := v.Verify(context.Background(), longCode)
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("Verify error = %v, want category %v", err, ErrMalformedResponse)
			}
			assertNoLeak(t, err.Error(), longCode)
			if prefix := longCode[:len(longCode)/2]; strings.Contains(err.Error(), prefix) {
				t.Errorf("error leaked a code prefix: %v", err)
			}
		})
	}
}

// TestVerifyRedactsCodeEchoedInErrmsg covers the provider message on both
// decode paths: the primary one and the failure-fields-only fallback.
func TestVerifyRedactsCodeEchoedInErrmsg(t *testing.T) {
	t.Parallel()

	const echoedCode = "echoed+code/value"

	msg := "invalid code " + echoedCode + " (" + url.QueryEscape(echoedCode) + ") secret " + testSecret
	quoted, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("json.Marshal returned an unexpected error: %v", err)
	}

	for name, body := range map[string]string{
		"primary decode":  `{"errcode":40029,"errmsg":` + string(quoted) + `}`,
		"fallback decode": `{"errcode":40029,"scope":7200,"errmsg":` + string(quoted) + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, body)
			v := newTestVerifier(t, srv.URL+exchangePath)

			_, err := v.Verify(context.Background(), echoedCode)
			var ve *VendorError
			if !errors.As(err, &ve) {
				t.Fatalf("Verify error = %v, want a *VendorError", err)
			}
			if ve.Code != 40029 {
				t.Errorf("VendorError.Code = %d, want 40029", ve.Code)
			}
			assertNoLeak(t, ve.Msg, echoedCode, testSecret)
			assertNoLeak(t, err.Error(), echoedCode, testSecret)
			if !strings.Contains(ve.Msg, redactionPlaceholder) {
				t.Errorf("VendorError.Msg did not mark the redaction: %q", ve.Msg)
			}
		})
	}
}

// TestVerifyRedactsCodeOverlappingSecretOrPlaceholder covers codes that are
// substrings of the placeholder or of the secret. Neither value may leak, and
// the placeholder must survive intact rather than be rewritten into garbage.
func TestVerifyRedactsCodeOverlappingSecretOrPlaceholder(t *testing.T) {
	t.Parallel()

	for name, code := range map[string]string{
		"code inside the placeholder":  "RED",
		"single character code":        "E",
		"code inside the secret":       testSecret[2:10],
		"code at the secret's start":   testSecret[:12],
		"code at the secret's end":     testSecret[len(testSecret)-12:],
		"code that is half the secret": testSecret[:len(testSecret)/2],
		// The URL carries "...&secret=<secret>", so this code overlaps the
		// secret's first byte from the left in the transport error.
		"code crossing the secret's left boundary": "t=" + testSecret[:1],
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			check := func(t *testing.T, text string) {
				t.Helper()

				if strings.Contains(text, testSecret) {
					t.Errorf("text leaked the secret: %s", text)
				}
				// Any run of 8 bytes or more is a leak, not just the
				// whole secret.
				const fragment = 8
				for i := 0; i+fragment <= len(testSecret); i++ {
					if part := testSecret[i : i+fragment]; strings.Contains(text, part) {
						t.Errorf("text leaked the secret fragment %q: %s", part, text)
						break
					}
				}
				// A code that is itself part of the placeholder cannot be
				// absent from the text; what matters is that the
				// placeholder is still whole and that no secret fragment
				// survives next to it.
				if !strings.Contains(redactionPlaceholder, code) && strings.Contains(text, code) {
					t.Errorf("text leaked the code %q: %s", code, text)
				}
				if !strings.Contains(text, redactionPlaceholder) {
					t.Errorf("text lost the placeholder: %s", text)
				}
				for _, garbage := range []string{"[[", "]]", "[REDACTED]ACTED", "[RE[REDACTED]"} {
					if strings.Contains(text, garbage) {
						t.Errorf("placeholder rewritten into %q: %s", garbage, text)
					}
				}
			}

			t.Run("transport failure", func(t *testing.T) {
				t.Parallel()

				srv, _ := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
				endpoint := srv.URL + exchangePath
				srv.Close()

				v := newTestVerifier(t, endpoint)
				_, err := v.Verify(context.Background(), code)
				if !errors.Is(err, ErrRetryable) {
					t.Fatalf("Verify error = %v, want category %v", err, ErrRetryable)
				}
				check(t, err.Error())
			})

			t.Run("errmsg echo", func(t *testing.T) {
				t.Parallel()

				srv, _ := newStubServer(t, http.StatusOK,
					`{"errcode":40029,"errmsg":"secret=`+testSecret+` code=`+code+`"}`)
				v := newTestVerifier(t, srv.URL+exchangePath)
				_, err := v.Verify(context.Background(), code)
				var ve *VendorError
				if !errors.As(err, &ve) {
					t.Fatalf("Verify error = %v, want a *VendorError", err)
				}
				check(t, ve.Msg)
				check(t, err.Error())
			})
		})
	}
}

func TestNewVerifierRefusesShortSecret(t *testing.T) {
	t.Parallel()

	for name, secret := range map[string]string{
		"one byte":      "k",
		"fifteen bytes": "0123456789abcde",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(Config{AppID: testAppID, AppSecret: secret})
			if v != nil {
				t.Error("NewVerifier returned a verifier for a short secret")
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("NewVerifier error = %v, want category %v", err, ErrUnavailable)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("construction error leaked the secret: %v", err)
			}
		})
	}

	t.Run("sixteen bytes is accepted", func(t *testing.T) {
		t.Parallel()

		if _, err := NewVerifier(Config{AppID: testAppID, AppSecret: "0123456789abcdef"}); err != nil {
			t.Fatalf("NewVerifier rejected a secret at the minimum length: %v", err)
		}
	})
}

// TestRedactionIsNotAGuessingOracle pins that the redacted text never depends
// on whether a caller-chosen code agrees with the secret's bytes. If it did, a
// caller able to read the error could confirm a guessed secret one character
// at a time by comparing the outputs for a right and a wrong guess.
func TestRedactionIsNotAGuessingOracle(t *testing.T) {
	t.Parallel()

	in := "code=x&grant_type=authorization_code&secret=" + testSecret + "&tail"
	last := testSecret[len(testSecret)-1:]
	pairs := map[string][2]string{
		"left boundary":            {"=" + testSecret[:1], "=" + "#"},
		"left boundary, two bytes": {"t=" + testSecret[:2], "t=" + testSecret[:1] + "#"},
		"right boundary":           {last + "&t", "#" + "&t"},
		"prefix":                   {testSecret[:3], testSecret[:2] + "#"},
	}
	for name, pair := range pairs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			right := redactValues(in, testSecret, pair[0])
			wrong := redactValues(in, testSecret, pair[1])
			if right != wrong {
				t.Errorf("output reveals the guess:\n right guess %q -> %q\n wrong guess %q -> %q",
					pair[0], right, pair[1], wrong)
			}
		})
	}
}

// TestVerifyIsNotAGuessingOracle pins the same property as
// TestRedactionIsNotAGuessingOracle at the surface a caller actually sees:
// the error Verify returns for a right and a wrong guess of the secret's
// boundary bytes must read the same.
func TestVerifyIsNotAGuessingOracle(t *testing.T) {
	t.Parallel()

	last := testSecret[len(testSecret)-1:]
	pairs := map[string][2]string{
		"left boundary":            {"=" + testSecret[:1], "=" + "#"},
		"left boundary, two bytes": {"t=" + testSecret[:2], "t=" + testSecret[:1] + "#"},
		"prefix":                   {testSecret[:3], testSecret[:2] + "#"},
	}

	t.Run("transport failure", func(t *testing.T) {
		t.Parallel()

		srv, _ := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
		endpoint := srv.URL + exchangePath
		srv.Close()
		v := newTestVerifier(t, endpoint)

		// The secret is the last query parameter, so the URL's closing
		// quote follows it in the transport error.
		cases := map[string][2]string{"right boundary": {last + `"`, "#" + `"`}}
		for name, pair := range pairs {
			cases[name] = pair
		}
		for name, pair := range cases {
			_, right := v.Verify(context.Background(), pair[0])
			_, wrong := v.Verify(context.Background(), pair[1])
			if right == nil || wrong == nil {
				t.Fatalf("%s: Verify succeeded against a closed server", name)
			}
			if right.Error() != wrong.Error() {
				t.Errorf("%s: error reveals the guess:\n right guess %q -> %q\n wrong guess %q -> %q",
					name, pair[0], right, pair[1], wrong)
			}
		}
	})

	t.Run("errmsg echo", func(t *testing.T) {
		t.Parallel()

		srv, _ := newStubServer(t, http.StatusOK,
			`{"errcode":40029,"errmsg":"grant_type=x&secret=`+testSecret+`&tail"}`)
		v := newTestVerifier(t, srv.URL+exchangePath)

		cases := map[string][2]string{"right boundary": {last + "&t", "#" + "&t"}}
		for name, pair := range pairs {
			cases[name] = pair
		}
		for name, pair := range cases {
			_, right := v.Verify(context.Background(), pair[0])
			_, wrong := v.Verify(context.Background(), pair[1])
			if right == nil || wrong == nil {
				t.Fatalf("%s: Verify accepted a refused exchange", name)
			}
			if right.Error() != wrong.Error() {
				t.Errorf("%s: error reveals the guess:\n right guess %q -> %q\n wrong guess %q -> %q",
					name, pair[0], right, pair[1], wrong)
			}
		}
	})
}

// TestVendorErrorUnwrapIsACopy pins the multi-error unwrap contract the guide
// documents: errors.Unwrap finds nothing, and changing the slice Unwrap
// returns does not change what the error matches.
func TestVendorErrorUnwrapIsACopy(t *testing.T) {
	t.Parallel()

	srv, _ := newStubServer(t, http.StatusOK, fixtureSecretMismatch)
	v := newTestVerifier(t, srv.URL+exchangePath)

	_, err := v.Verify(context.Background(), testCode)
	var ve *VendorError
	if !errors.As(err, &ve) {
		t.Fatalf("Verify error = %v, want a *VendorError", err)
	}
	if got := errors.Unwrap(ve); got != nil {
		t.Errorf("errors.Unwrap(*VendorError) = %v, want nil", got)
	}
	categories := ve.Unwrap()
	for i := range categories {
		categories[i] = nil
	}
	if !errors.Is(ve, ErrMisconfigured) || !errors.Is(ve, ErrInvalidCredential) {
		t.Errorf("mutating the Unwrap result changed the error's categories: %v", ve)
	}
}
