// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

// recordedLog keeps the records of INFO and above.
type recordedLog struct {
	mu      sync.Mutex
	records []recordedEntry
}

type recordedEntry struct {
	level   slog.Level
	message string
	attrs   map[string]slog.Value
}

func (e recordedEntry) String() string {
	return fmt.Sprintf("%s %s %v", e.level, e.message, e.attrs)
}

func (l *recordedLog) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

func (l *recordedLog) Handle(_ context.Context, record slog.Record) error {
	entry := recordedEntry{level: record.Level, message: record.Message, attrs: map[string]slog.Value{}}
	record.Attrs(func(attr slog.Attr) bool {
		if !attr.Equal(slog.Attr{}) {
			entry.attrs[attr.Key] = attr.Value
		}
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.records = append(l.records, entry)
	return nil
}

func (l *recordedLog) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *recordedLog) WithGroup(string) slog.Handler      { return l }

// take returns the records since the last call.
func (l *recordedLog) take() []recordedEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	taken := l.records
	l.records = nil
	return taken
}

func atLeast(records []recordedEntry, level slog.Level) []recordedEntry {
	return slices.DeleteFunc(slices.Clone(records), func(e recordedEntry) bool { return e.level < level })
}

const formContentType = "application/x-www-form-urlencoded"

var errDisk = errors.New("disk: detail of the store")

// departure is one way a call of a store fails while its caller may leave.
type departure struct {
	// leave is when the caller leaves; 0 stands for a caller that stays.
	leave time.Duration
	fail  func(context.Context) error
	want  slog.Level
}

func untilLeft(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

var departures = map[string]departure{
	"the store reports a cancellation nobody asked for": {fail: func(context.Context) error { return context.Canceled }, want: slog.LevelError},
	"the caller leaves after a while":                   {leave: 1100 * time.Millisecond, fail: untilLeft, want: slog.LevelWarn},
	"the caller leaves soon":                            {leave: 20 * time.Millisecond, fail: untilLeft, want: slog.LevelInfo},
	"the store fails while the caller leaves": {leave: 20 * time.Millisecond, want: slog.LevelError,
		fail: func(ctx context.Context) error { <-ctx.Done(); return errDisk }},
}

type departingClients struct {
	changingClient
	fail func(context.Context) error
}

func (s *departingClients) FindClientById(ctx context.Context, id string) (*models.Client, error) {
	if s.fail != nil {
		return nil, s.fail(ctx)
	}
	return s.changingClient.FindClientById(ctx, id)
}

type departingRefreshTokens struct {
	storage.RefreshTokenStore
	fail func(context.Context) error
}

func (s departingRefreshTokens) GetRefreshToken(ctx context.Context, _ string) (*models.RefreshToken, error) {
	return nil, s.fail(ctx)
}

type departingDeviceCodes struct {
	storage.DeviceFlowStore
	fail func(context.Context) error
}

func (s departingDeviceCodes) FindByDeviceCode(ctx context.Context, _ string) (*models.DeviceCode, error) {
	return nil, s.fail(ctx)
}

type departingPushedRequests struct {
	storage.PushedAuthorizationRequestStore
	fail func(context.Context) error
}

func (s departingPushedRequests) StorePushedAuthorizationRequest(ctx context.Context, _ string, _ *models.PushedAuthorizationRequest) error {
	return s.fail(ctx)
}

// departingSigningKeys fails for requests only: the server reads the
// credentials when it starts as well, within a limited time.
type departingSigningKeys struct {
	storage.SigningCredentialStore
	fail func(context.Context) error
}

func (s departingSigningKeys) GetSigningCredentials(ctx context.Context) (*tokens.SigningCredentials, error) {
	if _, limited := ctx.Deadline(); limited || ctx.Done() == nil {
		return s.SigningCredentialStore.GetSigningCredentials(ctx)
	}
	return nil, s.fail(ctx)
}

type departingReferenceTokens struct {
	storage.ReferenceTokenStore
	fail func(context.Context) error
}

func (s departingReferenceTokens) GetReferenceToken(ctx context.Context, _ string) (*models.Token, error) {
	return nil, s.fail(ctx)
}

// A caller that hangs up is no fault of the server, but a store that fails
// is, whether the caller waits for the answer or not.
func TestCanceledRequestLogLevel(t *testing.T) {
	const (
		token  = "/connect/token"
		secret = "client_id=app&client_secret=secret&"
	)
	type endpoint struct {
		method, path, form string
		configure          func(*setup, func(context.Context) error)
		// message is the record that names the failed store.
		message string
		status  int
	}
	endpoints := map[string]endpoint{
		"token": {"POST", token, secret + "grant_type=client_credentials&scope=api.read", func(s *setup, fail func(context.Context) error) {
			s.config.SetClientStore(&departingClients{changingClient{s.client}, fail})
		}, "Client store failed while loading client", 500},
		"refresh": {"POST", token, secret + "grant_type=refresh_token&refresh_token=the-handle", func(s *setup, fail func(context.Context) error) {
			s.config.SetRefreshTokenStore(departingRefreshTokens{fail: fail})
		}, "Refresh token store failed", 500},
		"device": {"POST", token, secret + "device_code=the-handle&grant_type=" + url.QueryEscape(wicket.GrantTypeDeviceCode), func(s *setup, fail func(context.Context) error) {
			s.config.SetDeviceFlowStore(departingDeviceCodes{fail: fail})
		}, "Device code validation failed", 500},
		"authorize": {"GET", strings.TrimPrefix(authorizeUrl, "https://issuer.example"), "", func(s *setup, fail func(context.Context) error) {
			s.config.SetClientStore(&departingClients{changingClient{s.client}, fail})
		}, "Client store failed while loading client", 500},
		"pushed request": {"POST", "/connect/pushedauthorization", secret + "response_type=code&scope=openid&" + strings.SplitN(authorizeUrl, "scope=openid&", 2)[1], func(s *setup, fail func(context.Context) error) {
			s.config.SetPushedAuthorizationRequestStore(departingPushedRequests{fail: fail})
			s.config.SetPushedAuthorizationDataProtectionProvider(reversible{})
			s.config.EnablePushedAuthorizationRequests(pushedauth.Options{})
		}, "pushed authorization request could not be stored", 500},
		"userinfo": {"GET", "/connect/userinfo", "", func(s *setup, fail func(context.Context) error) {
			s.config.SetReferenceTokenStore(departingReferenceTokens{fail: fail})
		}, "Reference token store failed while loading reference token", 500},
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing := storage_memory.NewMemorySigningCredentialStore(&tokens.SigningCredentials{Key: key, Algorithm: "ES256", Kid: "key"})
	endpoints["login receipt"] = endpoint{"GET", strings.TrimPrefix(authorizeUrl, "https://issuer.example") + "&prompt=login", "", func(s *setup, fail func(context.Context) error) {
		s.options.KeyManagement.Enabled = false
		s.config.SetSigningCredentialStores([]storage.SigningCredentialStore{departingSigningKeys{signing, fail}})
	}, "Login receipt cannot be issued, the user is not sent to the login page", 500}
	for name, endpoint := range endpoints {
		for how, d := range departures {
			t.Run(name+"/"+how, func(t *testing.T) {
				t.Parallel()
				log := &recordedLog{}
				h := tokenServer(t, func(s *setup) {
					s.config.SetLogger(slog.New(log))
					_ = s.client.SetAllowedGrantTypes([]string{"authorization_code", "client_credentials", wicket.GrantTypeDeviceCode})
					s.client.RedirectUris = []string{"https://app.example/cb"}
					s.config.SetHandleStorage(storage.HandleStorageRaw)
					endpoint.configure(s, d.fail)
				})
				// The first request brings up what the server has to say about its
				// configuration.
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://issuer.example/connect/token", nil))
				log.take()

				ctx, leave := context.WithCancel(context.Background())
				defer leave()
				if d.leave > 0 {
					timer := time.AfterFunc(d.leave, leave)
					defer timer.Stop()
				}
				r := httptest.NewRequestWithContext(ctx, endpoint.method, "https://issuer.example"+endpoint.path, strings.NewReader(endpoint.form))
				r.Header.Set("Authorization", "Bearer the-handle")
				if endpoint.method == http.MethodPost {
					r.Header.Del("Authorization")
					r.Header.Set("Content-Type", formContentType)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != endpoint.status {
					t.Errorf("status %d, want %d", w.Code, endpoint.status)
				}

				records := log.take()
				highest, named := slog.LevelInfo, 0
				for _, record := range records {
					highest = max(highest, record.level)
					if record.message == endpoint.message {
						named++
						if record.level != d.want {
							t.Errorf("%v, want level %s", record, d.want)
						}
						elapsed, ok := record.attrs["elapsedMs"]
						if !ok || elapsed.Kind() != slog.KindInt64 || elapsed.Int64() < d.leave.Milliseconds()-50 {
							t.Errorf("%v: elapsedMs missing or wrong", record)
						}
					}
				}
				if highest != d.want || named != 1 {
					t.Errorf("%d records name the store, highest level %s, want one and %s: %v", named, highest, d.want, records)
				}
				if text := fmt.Sprint(records); strings.Contains(text, "detail of the store") || strings.Contains(text, "the-handle") {
					t.Errorf("the log holds a handle or the text of the store: %s", text)
				}
			})
		}
	}
}

// What a client is refused is no fault of the server. A hint of a client that
// proved who it is is worth a look; anybody can send one for a public client.
func TestRefusalLogLevel(t *testing.T) {
	log := &recordedLog{}
	requireLevel := func(message string, want slog.Level) {
		t.Helper()
		var found []recordedEntry
		for _, record := range log.take() {
			if record.message == message {
				found = append(found, record)
			}
		}
		if len(found) != 1 || found[0].level != want {
			t.Errorf("%v, want one %q at %s", found, message, want)
		}
	}

	h, _ := refreshServer(t, func(s *setup) { s.config.SetLogger(slog.New(log)) })
	refreshToken := issueRefreshToken(t, h, "openid api.read offline_access")
	log.take()
	if code, body := post(h, "/connect/token", "grant_type", "refresh_token", "refresh_token", refreshToken, "scope", "openid billing.read"); code != 400 {
		t.Errorf("a scope outside the grant: %d %v", code, body)
	}
	requireLevel("Scope of the refresh request exceeds the grant or the maximum length", slog.LevelInfo)

	for public, want := range map[bool]slog.Level{true: slog.LevelInfo, false: slog.LevelWarn} {
		h := tokenServer(t, func(s *setup) {
			s.config.SetLogger(slog.New(log))
			_ = s.client.SetAllowedGrantTypes([]string{wicket.GrantTypeBackchannelAuthentication})
			s.client.RequireClientSecret = !public
		})
		log.take()
		if code, body := post(h, "/connect/ciba", "scope", "openid", "login_hint", "alice"); code != 400 {
			t.Errorf("login_hint: %d %v", code, body)
		}
		requireLevel("Backchannel authentication hint refused", want)
	}
}

type presentClock struct{}

func (presentClock) Now() time.Time { return time.Now() }

// A session id opens the session of its user, so a log only names its start.
func TestIntrospectionLogsAPrefixOfTheSessionId(t *testing.T) {
	const sessionId = "0123456789abcdef0123456789abcdef"
	log := &recordedLog{}
	var root *di.Root
	h := tokenServer(t, func(s *setup) {
		root = s.root
		s.config.SetLogger(slog.New(log))
		s.options.ServerSideSessions.Enabled = true
		s.config.SetSessionCookieDataProtectionProvider(reversible{})
		s.config.SetSessionStore(session.NewMemoryStore(presentClock{}))
		s.client.AccessTokenType = wicket.AccessTokenTypeReference
		s.resource.ApiSecrets = s.client.ClientSecrets
		s.config.SetResourceOwnerValidator(passwords{})
	})
	var handle string
	inScope(t, root, func(tokens storage.ReferenceTokenStore) error {
		handle = "the-handle"
		token := &models.Token{ClientId: "app", CreationTime: time.Now(), Lifetime: 300}
		for _, claim := range [][2]string{{"sub", "alice"}, {"sid", sessionId}, {"scope", "api.read"}} {
			token.Claims = append(token.Claims, claims.NewClaim(claims.WithClaimType(claim[0]), claims.WithClaimValue(claim[1])))
		}
		return tokens.StoreReferenceToken(context.Background(), handle, token)
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://issuer.example/connect/introspect", nil))
	log.take()

	r := httptest.NewRequest("POST", "https://issuer.example/connect/introspect", strings.NewReader("token="+handle))
	r.Header = basic("orders", "secret")
	r.Header.Set("Content-Type", formContentType)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "false") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	records := log.take()
	found := slices.IndexFunc(records, func(e recordedEntry) bool {
		return e.message == "Server-side session invalid for subject Id and session Id."
	})
	if found < 0 || records[found].attrs["sessionIdPrefix"].String() != sessionId[:6] || strings.Contains(fmt.Sprint(records), sessionId[:7]) {
		t.Errorf("records %v, want the first six characters of the session id and no more", records)
	}
	if loud := atLeast(records, slog.LevelWarn); len(loud) > 0 {
		t.Errorf("a successful introspection logs %v", loud)
	}
}

func basic(id, secret string) http.Header {
	return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))}}
}
