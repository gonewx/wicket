// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/refusedaddr"
)

const (
	refreshPath  = "/sns/oauth2/refresh_token"
	userInfoPath = "/sns/userinfo"

	// Token values chosen so that their query-encoded form differs from the
	// supplied one, which is the form a transport error carries.
	testAccessToken  = "AT+access/token=value&more"
	testRefreshToken = "RT+refresh/token=value&more"
	testOpenID       = "OPENID-T"
)

// newTestClient builds a Client whose three endpoints point at the supplied
// servers. An empty endpoint is left at its default.
func newTestClient(t *testing.T, exchange, refresh, userInfo string) Client {
	t.Helper()

	c, err := NewClient(Config{
		AppID:            testAppID,
		AppSecret:        testSecret,
		Endpoint:         exchange,
		RefreshEndpoint:  refresh,
		UserInfoEndpoint: userInfo,
	})
	if err != nil {
		t.Fatalf("NewClient returned an unexpected error: %v", err)
	}
	return c
}

// clientFor builds a Client whose every endpoint is the stub at srv.
func clientFor(t *testing.T, srv *httptest.Server) Client {
	t.Helper()
	return newTestClient(t, srv.URL+exchangePath, srv.URL+refreshPath, srv.URL+userInfoPath)
}

// assertQueryExactly fails unless query holds exactly the given parameters.
func assertQueryExactly(t *testing.T, query url.Values, want map[string]string) {
	t.Helper()

	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	wantKeys := make([]string, 0, len(want))
	for key := range want {
		wantKeys = append(wantKeys, key)
	}
	slices.Sort(keys)
	slices.Sort(wantKeys)
	if !slices.Equal(keys, wantKeys) {
		t.Errorf("query parameters = %v, want exactly %v", keys, wantKeys)
	}
	for key, value := range want {
		if got := query[key]; len(got) != 1 || got[0] != value {
			t.Errorf("query parameter %s = %q, want [%q]", key, got, value)
		}
	}
}

func assertExpiresIn(t *testing.T, got, before, after time.Time, seconds int) {
	t.Helper()

	lifetime := time.Duration(seconds) * time.Second
	if got.Before(before.Add(lifetime)) || got.After(after.Add(lifetime)) {
		t.Errorf("ExpiresAt = %v, want within [%v, %v]", got, before.Add(lifetime), after.Add(lifetime))
	}
}

func TestVerifyReturnsTokens(t *testing.T) {
	t.Parallel()

	for name, expiresIn := range map[string]string{
		"lifetime as a number":            `7200`,
		"lifetime as an integer string":   `"7200"`,
		"largest accepted lifetime":       `2147483647`,
		"largest accepted lifetime (str)": `"2147483647"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			body := `{"access_token":"AT","expires_in":` + expiresIn +
				`,"refresh_token":"RT","openid":"o","scope":"s"}`
			srv, _ := newStubServer(t, http.StatusOK, body)
			v := newTestVerifier(t, srv.URL+exchangePath)

			before := time.Now()
			identity, err := v.Verify(context.Background(), testCode)
			after := time.Now()
			if err != nil {
				t.Fatalf("Verify returned an unexpected error: %v", err)
			}
			if identity.AccessToken != "AT" || identity.RefreshToken != "RT" {
				t.Errorf("tokens = %q / %q, want AT / RT", identity.AccessToken, identity.RefreshToken)
			}
			if identity.OpenID != "o" || identity.Subject != "o" || identity.Scope != "s" ||
				identity.SubjectSource != SubjectFromOpenID {
				t.Errorf("identity fields changed: %+v", identity)
			}
			seconds := 7200
			if strings.Contains(expiresIn, "2147483647") {
				seconds = 2147483647
			}
			assertExpiresIn(t, identity.ExpiresAt, before, after, seconds)
		})
	}
}

func TestVerifyToleratesUnusableLifetime(t *testing.T) {
	t.Parallel()

	for name, field := range map[string]string{
		"absent":              ``,
		"null":                `,"expires_in":null`,
		"alphabetic string":   `,"expires_in":"abc"`,
		"fraction":            `,"expires_in":7200.5`,
		"zero":                `,"expires_in":0`,
		"negative":            `,"expires_in":-1`,
		"zero padded string":  `,"expires_in":"007200"`,
		"object":              `,"expires_in":{"v":7200}`,
		"array":               `,"expires_in":[7200]`,
		"boolean":             `,"expires_in":true`,
		"exponent":            `,"expires_in":7e3`,
		"past int32":          `,"expires_in":2147483648`,
		"past int32 string":   `,"expires_in":"2147483648"`,
		"overflowing integer": `,"expires_in":99999999999999999999`,
		"empty string":        `,"expires_in":""`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			body := `{"access_token":"AT","refresh_token":"RT","openid":"o","scope":"s"` + field + `}`
			srv, _ := newStubServer(t, http.StatusOK, body)
			v := newTestVerifier(t, srv.URL+exchangePath)

			identity, err := v.Verify(context.Background(), testCode)
			if err != nil {
				t.Fatalf("Verify returned an unexpected error for %s: %v", body, err)
			}
			if !identity.ExpiresAt.IsZero() {
				t.Errorf("ExpiresAt = %v, want the zero time", identity.ExpiresAt)
			}
			if identity.AccessToken != "AT" || identity.OpenID != "o" {
				t.Errorf("identity = %+v, want the rest of the response kept", identity)
			}
		})
	}
}

func TestRefreshSucceeds(t *testing.T) {
	t.Parallel()

	for name, expiresIn := range map[string]string{
		"lifetime as a number":          `7200`,
		"lifetime as an integer string": `"7200"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, rec := newStubServer(t, http.StatusOK, `{"access_token":"AT2","expires_in":`+expiresIn+
				`,"refresh_token":"RT2","openid":"o","scope":"snsapi_userinfo"}`)
			c := clientFor(t, srv)

			before := time.Now()
			token, err := c.Refresh(context.Background(), "RT")
			after := time.Now()
			if err != nil {
				t.Fatalf("Refresh returned an unexpected error: %v", err)
			}

			path, query := rec.snapshot()
			if path != refreshPath {
				t.Errorf("request path = %q, want %q", path, refreshPath)
			}
			assertQueryExactly(t, query, map[string]string{
				"appid":         testAppID,
				"grant_type":    "refresh_token",
				"refresh_token": "RT",
			})

			if token.AccessToken != "AT2" || token.RefreshToken != "RT2" ||
				token.OpenID != "o" || token.Scope != "snsapi_userinfo" {
				t.Errorf("token = %#v, want the response fields", token)
			}
			assertExpiresIn(t, token.ExpiresAt, before, after, 7200)
		})
	}

	t.Run("unusable lifetime", func(t *testing.T) {
		t.Parallel()

		srv, _ := newStubServer(t, http.StatusOK,
			`{"access_token":"AT2","expires_in":"abc","refresh_token":"RT2","openid":"o"}`)
		token, err := clientFor(t, srv).Refresh(context.Background(), "RT")
		if err != nil {
			t.Fatalf("Refresh returned an unexpected error: %v", err)
		}
		if !token.ExpiresAt.IsZero() {
			t.Errorf("ExpiresAt = %v, want the zero time", token.ExpiresAt)
		}
	})
}

func TestRefreshRefusesEmptyToken(t *testing.T) {
	t.Parallel()

	srv, rec := newStubServer(t, http.StatusOK, `{"access_token":"AT2"}`)
	_, err := clientFor(t, srv).Refresh(context.Background(), "")
	if !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("Refresh error = %v, want category %v", err, ErrInvalidCredential)
	}
	if path, _ := rec.snapshot(); path != "" {
		t.Errorf("an empty refresh token still reached the provider at %q", path)
	}
}

func TestRefreshRefusesResponseWithoutAccessToken(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"errcode zero":   `{"errcode":0,"access_token":"","refresh_token":"RT2","openid":"o"}`,
		"errcode absent": `{"refresh_token":"RT2","openid":"o"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, body)
			token, err := clientFor(t, srv).Refresh(context.Background(), "RT")
			if token != nil {
				t.Errorf("Refresh returned a token alongside a refusal: %v", token)
			}
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("Refresh error = %v, want category %v", err, ErrMalformedResponse)
			}
		})
	}
}

func TestUserInfoSucceeds(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		sex     string
		wantSex int
	}{
		"sex as a number":           {sex: `1`, wantSex: 1},
		"sex as an integer string":  {sex: `"2"`, wantSex: 2},
		"sex zero":                  {sex: `0`, wantSex: 0},
		"sex alphabetic":            {sex: `"male"`, wantSex: 0},
		"sex fraction":              {sex: `1.5`, wantSex: 0},
		"sex null":                  {sex: `null`, wantSex: 0},
		"sex object":                {sex: `{}`, wantSex: 0},
		"sex zero padded string":    {sex: `"01"`, wantSex: 0},
		"sex overflowing the range": {sex: `99999999999999999999`, wantSex: 0},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			body := `{"openid":"o","nickname":"Nick","sex":` + tc.sex + `,"province":"P","city":"C",` +
				`"country":"CN","headimgurl":"https://img.example/a.png","privilege":["p1","p2"],` +
				`"unionid":"U"}`
			srv, rec := newStubServer(t, http.StatusOK, body)
			c := clientFor(t, srv)

			profile, err := c.UserInfo(context.Background(), "AT", "o")
			if err != nil {
				t.Fatalf("UserInfo returned an unexpected error: %v", err)
			}

			path, query := rec.snapshot()
			if path != userInfoPath {
				t.Errorf("request path = %q, want %q", path, userInfoPath)
			}
			assertQueryExactly(t, query, map[string]string{"access_token": "AT", "openid": "o"})

			want := UserProfile{
				OpenID:     "o",
				UnionID:    "U",
				Nickname:   "Nick",
				Sex:        tc.wantSex,
				Province:   "P",
				City:       "C",
				Country:    "CN",
				HeadImgURL: "https://img.example/a.png",
				Privilege:  []string{"p1", "p2"},
			}
			if profile.OpenID != want.OpenID || profile.UnionID != want.UnionID ||
				profile.Nickname != want.Nickname || profile.Sex != want.Sex ||
				profile.Province != want.Province || profile.City != want.City ||
				profile.Country != want.Country || profile.HeadImgURL != want.HeadImgURL ||
				!slices.Equal(profile.Privilege, want.Privilege) {
				t.Errorf("profile = %+v, want %+v", *profile, want)
			}
		})
	}
}

func TestUserInfoRefusesEmptyInput(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][2]string{
		"empty access token": {"", "o"},
		"empty openid":       {"AT", ""},
		"both empty":         {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, rec := newStubServer(t, http.StatusOK, `{"openid":"o"}`)
			_, err := clientFor(t, srv).UserInfo(context.Background(), args[0], args[1])
			if !errors.Is(err, ErrInvalidCredential) {
				t.Fatalf("UserInfo error = %v, want category %v", err, ErrInvalidCredential)
			}
			if path, _ := rec.snapshot(); path != "" {
				t.Errorf("an incomplete request still reached the provider at %q", path)
			}
		})
	}
}

func TestUserInfoRefusesForeignOrMissingIdentifier(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"openid absent":    `{"nickname":"Nick"}`,
		"openid empty":     `{"openid":"","nickname":"Nick"}`,
		"another openid":   `{"openid":"other","nickname":"Nick"}`,
		"errcode zero too": `{"errcode":0,"openid":"other"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, body)
			profile, err := clientFor(t, srv).UserInfo(context.Background(), "AT", "o")
			if profile != nil {
				t.Errorf("UserInfo returned a profile alongside a refusal: %+v", profile)
			}
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("UserInfo error = %v, want category %v", err, ErrMalformedResponse)
			}
		})
	}
}

// callUnderTest runs one of the three calls against c with the package's test
// tokens and returns its error. sensitive lists the values its error text must
// not carry.
type callUnderTest struct {
	run       func(c Client) error
	sensitive []string
}

func allCalls() map[string]callUnderTest {
	return map[string]callUnderTest{
		"verify": {
			run: func(c Client) error {
				_, err := c.Verify(context.Background(), testCode)
				return err
			},
			sensitive: []string{testSecret, testCode},
		},
		"refresh": {
			run: func(c Client) error {
				_, err := c.Refresh(context.Background(), testRefreshToken)
				return err
			},
			sensitive: []string{testSecret, testRefreshToken},
		},
		"userinfo": {
			run: func(c Client) error {
				_, err := c.UserInfo(context.Background(), testAccessToken, testOpenID)
				return err
			},
			sensitive: []string{testSecret, testAccessToken},
		},
	}
}

func TestTokenCallsClassifyVendorCodes(t *testing.T) {
	t.Parallel()

	codes := map[int]struct {
		want              error
		wantMisconfigured bool
	}{
		40003: {want: ErrInvalidCredential},
		40029: {want: ErrInvalidCredential},
		40030: {want: ErrInvalidCredential},
		42001: {want: ErrInvalidCredential},
		42002: {want: ErrInvalidCredential},
		40001: {want: ErrInvalidCredential, wantMisconfigured: true},
		45011: {want: ErrRetryable},
		-1:    {want: ErrRetryable},
	}

	// The message quotes every token and the secret, raw and encoded, so
	// each call's own redaction is exercised against it.
	msg := "refresh token " + testRefreshToken + " (" + url.QueryEscape(testRefreshToken) +
		") access token " + testAccessToken + " (" + url.QueryEscape(testAccessToken) +
		") code " + testCode + " secret " + testSecret
	quoted, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("json.Marshal returned an unexpected error: %v", err)
	}

	for callName, call := range allCalls() {
		for code, tc := range codes {
			for shape, body := range map[string]string{
				"primary decode":  fmt.Sprintf(`{"errcode":%d,"errmsg":%s}`, code, quoted),
				"fallback decode": fmt.Sprintf(`{"errcode":"%d","openid":42,"errmsg":%s}`, code, quoted),
			} {
				t.Run(fmt.Sprintf("%s/%d/%s", callName, code, shape), func(t *testing.T) {
					t.Parallel()

					srv, _ := newStubServer(t, http.StatusOK, body)
					err := call.run(clientFor(t, srv))

					var ve *VendorError
					if !errors.As(err, &ve) {
						t.Fatalf("error = %v, want a *VendorError", err)
					}
					if ve.Code != code {
						t.Errorf("VendorError.Code = %d, want %d", ve.Code, code)
					}
					if !errors.Is(err, tc.want) {
						t.Errorf("error = %v, want category %v", err, tc.want)
					}
					if got := errors.Is(err, ErrMisconfigured); got != tc.wantMisconfigured {
						t.Errorf("errors.Is(err, ErrMisconfigured) = %v, want %v", got, tc.wantMisconfigured)
					}
					assertNoLeak(t, ve.Msg, call.sensitive...)
					assertNoLeak(t, err.Error(), call.sensitive...)
					if !strings.Contains(ve.Msg, redactionPlaceholder) {
						t.Errorf("VendorError.Msg did not mark the redaction: %q", ve.Msg)
					}
				})
			}
		}
	}
}

func TestTokenCallsClassifyTransportAndStatus(t *testing.T) {
	t.Parallel()

	for callName, call := range allCalls() {
		t.Run(callName+"/transport failure", func(t *testing.T) {
			t.Parallel()

			base := "http://" + refusedaddr.New(t)
			c := newTestClient(t, base+exchangePath, base+refreshPath, base+userInfoPath)

			err := call.run(c)
			if !errors.Is(err, ErrRetryable) {
				t.Fatalf("error = %v, want category %v", err, ErrRetryable)
			}
			assertNoLeak(t, err.Error(), call.sensitive...)
			if !strings.Contains(err.Error(), redactionPlaceholder) {
				t.Errorf("transport error did not mark the redaction: %v", err)
			}
		})

		for status, want := range map[int]error{
			http.StatusBadGateway:      ErrRetryable,
			http.StatusTooManyRequests: ErrRetryable,
			http.StatusRequestTimeout:  ErrRetryable,
			http.StatusForbidden:       ErrMalformedResponse,
			http.StatusFound:           ErrMalformedResponse,
		} {
			t.Run(fmt.Sprintf("%s/status %d", callName, status), func(t *testing.T) {
				t.Parallel()

				srv, _ := newStubServer(t, status, "echo "+testAccessToken+" "+testRefreshToken)
				err := call.run(clientFor(t, srv))
				if !errors.Is(err, want) {
					t.Fatalf("error = %v, want category %v", err, want)
				}
				assertNoLeak(t, err.Error(), call.sensitive...)
			})
		}

		t.Run(callName+"/body read failure", func(t *testing.T) {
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

			err := call.run(clientFor(t, srv))
			if !errors.Is(err, ErrRetryable) {
				t.Fatalf("error = %v, want category %v", err, ErrRetryable)
			}
			assertNoLeak(t, err.Error(), call.sensitive...)
		})
	}
}

func TestTokenCallsPreserveContextSentinels(t *testing.T) {
	t.Parallel()

	runs := map[string]func(ctx context.Context, c Client) error{
		"refresh": func(ctx context.Context, c Client) error {
			_, err := c.Refresh(ctx, testRefreshToken)
			return err
		},
		"userinfo": func(ctx context.Context, c Client) error {
			_, err := c.UserInfo(ctx, testAccessToken, testOpenID)
			return err
		},
	}
	sensitive := []string{testSecret, testAccessToken, testRefreshToken}

	for name, run := range runs {
		t.Run(name+"/cancelled", func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, "{}")
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			err := run(ctx, clientFor(t, srv))
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want it to unwrap to context.Canceled", err)
			}
			if errors.Is(err, ErrRetryable) {
				t.Errorf("a cancelled call was classified retryable: %v", err)
			}
			assertNoLeak(t, err.Error(), sensitive...)
		})

		t.Run(name+"/deadline exceeded", func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			}))
			t.Cleanup(srv.Close)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			t.Cleanup(cancel)

			err := run(ctx, clientFor(t, srv))
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrRetryable) {
				t.Fatalf("error = %v, want context.DeadlineExceeded and %v", err, ErrRetryable)
			}
			assertNoLeak(t, err.Error(), sensitive...)
		})
	}
}

func TestDecodeFailureWithholdsBodyCarryingToken(t *testing.T) {
	t.Parallel()

	for callName, call := range allCalls() {
		for name, body := range map[string]string{
			"access token":  `{"access_token":"LEAKED-AT-VALUE","openid":123}`,
			"refresh token": `{"refresh_token":"LEAKED-RT-VALUE","openid":123}`,
		} {
			t.Run(callName+"/"+name, func(t *testing.T) {
				t.Parallel()

				srv, _ := newStubServer(t, http.StatusOK, body)
				err := call.run(clientFor(t, srv))
				if !errors.Is(err, ErrMalformedResponse) {
					t.Fatalf("error = %v, want category %v", err, ErrMalformedResponse)
				}
				assertNoLeak(t, err.Error(), "LEAKED-AT-VALUE", "LEAKED-RT-VALUE")
				if !strings.Contains(err.Error(), tokenBodyWithheld) {
					t.Errorf("error = %v, want the fixed withholding note", err)
				}
			})
		}

		t.Run(callName+"/body without a token is still echoed", func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, `<html>gateway says no</html>`)
			err := call.run(clientFor(t, srv))
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("error = %v, want category %v", err, ErrMalformedResponse)
			}
			if !strings.Contains(err.Error(), "gateway says no") {
				t.Errorf("error = %v, want the body echoed", err)
			}
		})

		t.Run(callName+"/echoed sensitive values are redacted", func(t *testing.T) {
			t.Parallel()

			echoed := "gateway error for " + strings.Join(call.sensitive, " ") + " " +
				url.QueryEscape(call.sensitive[1])
			srv, _ := newStubServer(t, http.StatusOK, echoed)
			err := call.run(clientFor(t, srv))
			if !errors.Is(err, ErrMalformedResponse) {
				t.Fatalf("error = %v, want category %v", err, ErrMalformedResponse)
			}
			assertNoLeak(t, err.Error(), call.sensitive...)
		})
	}
}

func TestTokenCallsUseTheirOwnEndpoints(t *testing.T) {
	t.Parallel()

	exchange, exchangeRec := newStubServer(t, http.StatusOK, fixtureSuccessWithUnionID)
	refresh, refreshRec := newStubServer(t, http.StatusOK, `{"access_token":"AT2","openid":"o"}`)
	userInfo, userInfoRec := newStubServer(t, http.StatusOK, `{"openid":"o"}`)

	c := newTestClient(t, exchange.URL+"/x", refresh.URL+"/r", userInfo.URL+"/u")

	if _, err := c.Refresh(context.Background(), "RT"); err != nil {
		t.Fatalf("Refresh returned an unexpected error: %v", err)
	}
	if path, _ := refreshRec.snapshot(); path != "/r" {
		t.Errorf("refresh path = %q, want /r", path)
	}
	if path, _ := exchangeRec.snapshot(); path != "" {
		t.Errorf("Refresh reached the exchange endpoint at %q", path)
	}
	if path, _ := userInfoRec.snapshot(); path != "" {
		t.Errorf("Refresh reached the userinfo endpoint at %q", path)
	}

	if _, err := c.UserInfo(context.Background(), "AT", "o"); err != nil {
		t.Fatalf("UserInfo returned an unexpected error: %v", err)
	}
	if path, _ := userInfoRec.snapshot(); path != "/u" {
		t.Errorf("userinfo path = %q, want /u", path)
	}
	if path, _ := exchangeRec.snapshot(); path != "" {
		t.Errorf("UserInfo reached the exchange endpoint at %q", path)
	}

	if _, err := c.Verify(context.Background(), testCode); err != nil {
		t.Fatalf("Verify returned an unexpected error: %v", err)
	}
	if path, _ := exchangeRec.snapshot(); path != "/x" {
		t.Errorf("exchange path = %q, want /x", path)
	}
}

func TestNewClientAppliesDefaultsAndRefusesUnusableEndpoints(t *testing.T) {
	t.Parallel()

	c, err := NewClient(Config{AppID: testAppID, AppSecret: testSecret})
	if err != nil {
		t.Fatalf("NewClient returned an unexpected error: %v", err)
	}
	impl, ok := c.(*verifier)
	if !ok {
		t.Fatalf("NewClient returned %T, want the package's own verifier type", c)
	}
	if impl.endpoint != DefaultEndpoint || impl.refreshEndpoint != DefaultRefreshEndpoint ||
		impl.userInfoEndpoint != DefaultUserInfoEndpoint {
		t.Errorf("endpoints = %q, %q, %q, want the defaults",
			impl.endpoint, impl.refreshEndpoint, impl.userInfoEndpoint)
	}

	for name, cfg := range map[string]Config{
		"refresh endpoint with a query":   {RefreshEndpoint: "https://example.test/r?x=1"},
		"refresh endpoint foreign scheme": {RefreshEndpoint: "file:///etc/passwd"},
		"userinfo endpoint without host":  {UserInfoEndpoint: "https:///u"},
		"userinfo endpoint no scheme":     {UserInfoEndpoint: "example.test/u"},
	} {
		cfg.AppID, cfg.AppSecret = testAppID, testSecret
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if c, err := NewClient(cfg); !errors.Is(err, ErrUnavailable) || c != nil {
				t.Errorf("NewClient = %v, %v, want nil and category %v", c, err, ErrUnavailable)
			}
			if v, err := NewVerifier(cfg); !errors.Is(err, ErrUnavailable) || v != nil {
				t.Errorf("NewVerifier = %v, %v, want nil and category %v", v, err, ErrUnavailable)
			}
		})
	}

	t.Run("missing credentials", func(t *testing.T) {
		t.Parallel()

		if c, err := NewClient(Config{AppID: testAppID}); !errors.Is(err, ErrUnavailable) || c != nil {
			t.Errorf("NewClient = %v, %v, want nil and category %v", c, err, ErrUnavailable)
		}
	})
}

func TestNewVerifierResultIsAClient(t *testing.T) {
	t.Parallel()

	v := newTestVerifier(t, "")
	if _, ok := v.(Client); !ok {
		t.Errorf("NewVerifier returned %T, which does not satisfy Client", v)
	}
}

func TestConfigRenderingCarriesTheNewEndpoints(t *testing.T) {
	t.Parallel()

	cfg := Config{
		AppID:            testAppID,
		AppSecret:        testSecret,
		Endpoint:         "https://x.example/e",
		RefreshEndpoint:  "https://x.example/refresh-endpoint",
		UserInfoEndpoint: "https://x.example/userinfo-endpoint",
	}

	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal returned an unexpected error: %v", err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("configured", "cfg", cfg)

	v, err := NewVerifier(cfg)
	if err != nil {
		t.Fatalf("NewVerifier returned an unexpected error: %v", err)
	}

	for name, rendered := range map[string]string{
		"config value":   fmt.Sprintf("%v", cfg),
		"config verbose": fmt.Sprintf("%+v", cfg),
		"config json":    string(encoded),
		"config slog":    logged.String(),
		"verifier value": fmt.Sprintf("%v", v),
	} {
		if strings.Contains(rendered, testSecret) {
			t.Errorf("%s leaked the application secret: %s", name, rendered)
		}
		for _, endpoint := range []string{cfg.RefreshEndpoint, cfg.UserInfoEndpoint} {
			if !strings.Contains(rendered, endpoint) {
				t.Errorf("%s does not show %s: %s", name, endpoint, rendered)
			}
		}
	}
}

func TestTokenCarryingTypesNeverRenderTokens(t *testing.T) {
	t.Parallel()

	expires := time.Date(2026, time.November, 25, 12, 0, 0, 0, time.UTC)
	identity := VerifiedIdentity{
		Subject:       "S",
		SubjectSource: SubjectFromUnionID,
		UnionID:       "S",
		OpenID:        "O",
		Scope:         "snsapi_userinfo",
		AccessToken:   testAccessToken,
		RefreshToken:  testRefreshToken,
		ExpiresAt:     expires,
	}
	token := RefreshedToken{
		AccessToken:  testAccessToken,
		RefreshToken: testRefreshToken,
		ExpiresAt:    expires,
		OpenID:       "O",
		Scope:        "snsapi_userinfo",
	}

	renderings := func(value, pointer, slice any) map[string]string {
		var logged bytes.Buffer
		slog.New(slog.NewJSONHandler(&logged, nil)).Info("got", "value", value, "pointer", pointer)

		out := map[string]string{"slog json": logged.String()}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
			out["value "+verb] = fmt.Sprintf(verb, value)
			out["pointer "+verb] = fmt.Sprintf(verb, pointer)
			out["slice "+verb] = fmt.Sprintf(verb, slice)
		}
		return out
	}

	all := map[string]map[string]string{
		"VerifiedIdentity": renderings(identity, &identity, []VerifiedIdentity{identity}),
		"RefreshedToken":   renderings(token, &token, []*RefreshedToken{&token}),
	}
	for typeName, rendered := range all {
		for name, text := range rendered {
			assertNoLeak(t, text, testAccessToken, testRefreshToken)
			// %x hex-encodes the whole rendering, so the placeholder can
			// only be looked for in the readable forms.
			if !strings.Contains(name, "%x") && !strings.Contains(text, redactionPlaceholder) {
				t.Errorf("%s %s did not mark the redaction: %s", typeName, name, text)
			}
		}
	}

	t.Run("readable fields stay visible", func(t *testing.T) {
		t.Parallel()

		for _, text := range []string{fmt.Sprintf("%v", identity), fmt.Sprintf("%#v", identity)} {
			if !strings.Contains(text, "snsapi_userinfo") || !strings.Contains(text, "2026") {
				t.Errorf("rendering lost a readable field: %s", text)
			}
		}
	})

	t.Run("empty tokens render empty", func(t *testing.T) {
		t.Parallel()

		empty := VerifiedIdentity{Subject: "S"}
		if text := empty.String(); strings.Contains(text, redactionPlaceholder) {
			t.Errorf("an empty token rendered as redacted: %s", text)
		}
		if text := (RefreshedToken{}).GoString(); strings.Contains(text, redactionPlaceholder) {
			t.Errorf("an empty token rendered as redacted: %s", text)
		}
	})

	t.Run("json keeps the tokens for the caller to store", func(t *testing.T) {
		t.Parallel()

		encoded, err := json.Marshal(identity)
		if err != nil {
			t.Fatalf("json.Marshal returned an unexpected error: %v", err)
		}
		var decoded VerifiedIdentity
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("json.Unmarshal returned an unexpected error: %v", err)
		}
		if decoded.AccessToken != testAccessToken || decoded.RefreshToken != testRefreshToken {
			t.Errorf("json round trip lost the tokens: %+v", decoded)
		}
	})
}

// TestProtectedRedactorMergesOverlappingTokens pins that a token overlapping
// another protected value is not discarded, so no part of it is left in clear.
func TestProtectedRedactorMergesOverlappingTokens(t *testing.T) {
	t.Parallel()

	token := testSecret[len(testSecret)-6:] + "TOKENTAIL"
	in := "x=" + testSecret + "TOKENTAIL&y"
	got := newProtectedRedactor(testSecret, token).apply(in)
	if want := "x=" + redactionPlaceholder + "&y"; got != want {
		t.Errorf("apply() = %q, want %q", got, want)
	}
}

// TestDecodeFailureRedactsTokenFieldsTheMarkerMisses covers token keys that
// encoding/json matches but the literal marker check does not: a key in
// another case, and one written with an escape. It also pins both forms a
// token value is redacted in: as written in the body, which differs from the
// decoded value when the value carries an escape, and decoded, which is how
// it reads when the body repeats it elsewhere.
func TestDecodeFailureRedactsTokenFieldsTheMarkerMisses(t *testing.T) {
	t.Parallel()

	const leaked = "LEAKED-TOKEN-VALUE"
	// escape is a JSON unicode escape prefix, spelled out so the source
	// holds no escape sequence of its own.
	escape := string(rune(0x5c)) + "u"

	type decodeCase struct {
		body   string
		leaked string
	}
	for callName, call := range allCalls() {
		for name, tc := range map[string]decodeCase{
			"upper case access token": {`{"ACCESS_TOKEN":"` + leaked + `","openid":42}`, leaked},
			"escaped access token":    {`{"` + escape + `0061ccess_token":"` + leaked + `","openid":42}`, leaked},
			"mixed case refresh":      {`{"Refresh_Token":"` + leaked + `","openid":42}`, leaked},
			"escaped refresh token":   {`{"` + escape + `0072efresh_token":"` + leaked + `","openid":42}`, leaked},
			// Only the value as written matches here: its decoded form
			// "SEKRIT-TOK" does not occur in the body.
			"escape inside token value": {`{"ACCESS_TOKEN":"SEKRIT` + escape + `002dTOK","openid":42}`, "SEKRIT"},
			// Only the decoded value matches the repeat inside errmsg,
			// which carries no quotes around it.
			"token repeated in errmsg": {`{"ACCESS_TOKEN":"ECHOTOK","errmsg":"echo ECHOTOK","openid":42}`, "ECHOTOK"},
		} {
			t.Run(callName+"/"+name, func(t *testing.T) {
				t.Parallel()

				srv, _ := newStubServer(t, http.StatusOK, tc.body)
				err := call.run(clientFor(t, srv))
				if !errors.Is(err, ErrMalformedResponse) {
					t.Fatalf("error = %v, want category %v", err, ErrMalformedResponse)
				}
				if strings.Contains(err.Error(), tc.leaked) {
					t.Errorf("error text leaked the token value: %v", err)
				}
			})
		}
	}
}

// TestTokenCallsProtectTheSuppliedToken pins, at the call surface, that a
// supplied token overlapping the secret in an echo is merged with it rather
// than discarded, which would leave the token's tail in clear text.
func TestTokenCallsProtectTheSuppliedToken(t *testing.T) {
	t.Parallel()

	token := testSecret[len(testSecret)-6:] + "TOKENTAIL"
	body := `{"errcode":40030,"errmsg":"echo ` + testSecret + `TOKENTAIL"}`

	for name, run := range map[string]func(c Client) error{
		"refresh": func(c Client) error {
			_, err := c.Refresh(context.Background(), token)
			return err
		},
		"userinfo": func(c Client) error {
			_, err := c.UserInfo(context.Background(), token, testOpenID)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv, _ := newStubServer(t, http.StatusOK, body)
			err := run(clientFor(t, srv))
			var ve *VendorError
			if !errors.As(err, &ve) {
				t.Fatalf("error = %v, want a *VendorError", err)
			}
			for _, text := range []string{err.Error(), ve.Msg} {
				if strings.Contains(text, "TOKENTAIL") {
					t.Errorf("text leaked the token tail: %s", text)
				}
			}
		})
	}
}
