// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type deviceTestClock struct{}

func (deviceTestClock) Now() time.Time { return time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC) }

// fixedUserCodeGenerator returns a fixed user code.
type fixedUserCodeGenerator struct {
	code       string
	retryLimit int
}

func (g *fixedUserCodeGenerator) Generate() string        { return g.code }
func (g *fixedUserCodeGenerator) GetUserCodeType() string { return "fixed" }
func (g *fixedUserCodeGenerator) GetRetryLimit() int      { return g.retryLimit }

type fixedUserCodeService struct{ generator services.UserCodeGenerator }

func (s *fixedUserCodeService) GetGenerator(string) services.UserCodeGenerator { return s.generator }

// fakeDeviceFlowCodeService answers FindByUserCode with a fixed result and
// records StoreDeviceAuthorization calls.
type fakeDeviceFlowCodeService struct {
	findResult *storage_models.DeviceCode
	findErr    error
	findCalls  int
	storeCalls int
}

func (s *fakeDeviceFlowCodeService) StoreDeviceAuthorization(ctx context.Context, userCode string, data *storage_models.DeviceCode) (string, error) {
	s.storeCalls++
	return "device-code-handle", nil
}

func (s *fakeDeviceFlowCodeService) FindByUserCode(ctx context.Context, userCode string) (*storage_models.DeviceCode, error) {
	s.findCalls++
	return s.findResult, s.findErr
}

func (s *fakeDeviceFlowCodeService) FindByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	return nil, storage.ErrNotFound
}

func (s *fakeDeviceFlowCodeService) UpdateByUserCode(ctx context.Context, userCode string, data *storage_models.DeviceCode, expectedVersion int) error {
	return nil
}

func (s *fakeDeviceFlowCodeService) TakeByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	return nil, storage.ErrNotFound
}

func (s *fakeDeviceFlowCodeService) RemoveByDeviceCode(ctx context.Context, deviceCode string) error {
	return nil
}

type deviceGeneratorFixture struct {
	options   *config_options.WicketOptions
	generator *fixedUserCodeGenerator
	codes     *fakeDeviceFlowCodeService
	client    *storage_models.Client
}

func newDeviceGeneratorFixture() *deviceGeneratorFixture {
	options := config_options.NewWicketOptions()
	options.UserInteraction.DeviceVerificationUrl = "https://idp.example.com/device"
	options.UserInteraction.DeviceVerificationUserCodeParameter = "userCode"
	options.DeviceFlow.Interval = 5
	return &deviceGeneratorFixture{
		options:   options,
		generator: &fixedUserCodeGenerator{code: "123456789", retryLimit: 5},
		codes:     &fakeDeviceFlowCodeService{findErr: storage.ErrNotFound},
		client:    &storage_models.Client{ClientId: "device", DeviceCodeLifetime: 300},
	}
}

func (f *deviceGeneratorFixture) handle(t *testing.T) (*DeviceAuthorizationResponseGenerator, *validators_models.DeviceAuthorizationRequestValidationResult) {
	t.Helper()
	g := NewDeviceAuthorizationResponseGenerator(
		f.options,
		&fixedUserCodeService{generator: f.generator},
		f.codes,
		deviceTestClock{},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	request := &validators_models.ValidatedDeviceAuthorizationRequest{ValidatedRequest: validators_models.NewValidatedRequest()}
	request.SetClient(f.client, nil, "")
	return g, &validators_models.DeviceAuthorizationRequestValidationResult{ValidatedRequest: request}
}

func intPtr(v int) *int { return &v }

func TestDeviceAuthorizationResponseUserCodeAvailability(t *testing.T) {
	cases := []struct {
		name    string
		findErr error
	}{
		{name: "not found sentinel", findErr: storage.ErrNotFound},
		{name: "wrapped not found sentinel", findErr: fmt.Errorf("device store: %w", storage.ErrNotFound)},
		{name: "nil record nil error", findErr: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceGeneratorFixture()
			f.codes.findErr = tc.findErr
			g, result := f.handle(t)

			response, err := g.Handle(context.Background(), result, "https://idp.example.com")
			if err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if response.UserCode != "123456789" {
				t.Fatalf("user code = %q, want 123456789", response.UserCode)
			}
			if f.codes.storeCalls != 1 {
				t.Fatalf("StoreDeviceAuthorization calls = %d, want 1", f.codes.storeCalls)
			}
		})
	}
}

func TestDeviceAuthorizationResponseUserCodeLookupFailurePropagates(t *testing.T) {
	f := newDeviceGeneratorFixture()
	boom := errors.New("boom")
	f.codes.findErr = boom
	g, result := f.handle(t)

	response, err := g.Handle(context.Background(), result, "https://idp.example.com")
	if response != nil {
		t.Fatalf("response = %+v, want nil", response)
	}
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapping %v", err, boom)
	}
	if f.codes.findCalls != 1 {
		t.Fatalf("FindByUserCode calls = %d, want 1 (no retry on storage failure)", f.codes.findCalls)
	}
	if f.codes.storeCalls != 0 {
		t.Fatalf("StoreDeviceAuthorization calls = %d, want 0", f.codes.storeCalls)
	}
}

func TestDeviceAuthorizationResponseUserCodeExhaustsRetries(t *testing.T) {
	f := newDeviceGeneratorFixture()
	f.codes.findErr = nil
	f.codes.findResult = &storage_models.DeviceCode{ClientId: "other"}
	g, result := f.handle(t)

	response, err := g.Handle(context.Background(), result, "https://idp.example.com")
	if response != nil || err == nil || !strings.Contains(err.Error(), "Unable to create unique device flow user code") {
		t.Fatalf("Handle = (%+v, %v), want unique user code error", response, err)
	}
	if f.codes.findCalls != f.generator.retryLimit {
		t.Fatalf("FindByUserCode calls = %d, want %d", f.codes.findCalls, f.generator.retryLimit)
	}
	if f.codes.storeCalls != 0 {
		t.Fatalf("StoreDeviceAuthorization calls = %d, want 0", f.codes.storeCalls)
	}
}

func TestDeviceAuthorizationResponseVerificationUriCompleteIsEscaped(t *testing.T) {
	f := newDeviceGeneratorFixture()
	f.options.UserInteraction.DeviceVerificationUserCodeParameter = "user code"
	f.generator.code = "a&b=c"
	g, result := f.handle(t)

	response, err := g.Handle(context.Background(), result, "https://idp.example.com")
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	want := "https://idp.example.com/device?user+code=a%26b%3Dc"
	if response.VerificationUriComplete != want {
		t.Fatalf("verification_uri_complete = %q, want %q", response.VerificationUriComplete, want)
	}
}

func TestDeviceAuthorizationResponseVerificationUriCompleteFallbackIsEscaped(t *testing.T) {
	f := newDeviceGeneratorFixture()
	f.options.UserInteraction.DeviceVerificationUrl = "https://idp.example.com/device?a=%zz"
	f.options.UserInteraction.DeviceVerificationUserCodeParameter = "user code"
	f.generator.code = "a&b=c"
	g, result := f.handle(t)

	response, err := g.Handle(context.Background(), result, "https://idp.example.com")
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	want := "https://idp.example.com/device?a=%zz&user+code=a%26b%3Dc"
	if response.VerificationUriComplete != want {
		t.Fatalf("verification_uri_complete = %q, want %q", response.VerificationUriComplete, want)
	}
}

func TestDeviceAuthorizationResponseVerificationUriCompleteQuery(t *testing.T) {
	cases := []struct {
		name         string
		url          string
		wantUri      string
		wantComplete string
		prefix       bool
	}{
		{
			name:         "no query",
			url:          "https://idp.example.com/device",
			wantUri:      "https://idp.example.com/device",
			wantComplete: "https://idp.example.com/device?userCode=123456789",
			prefix:       true,
		},
		{
			name:         "existing query",
			url:          "https://idp.example.com/device?tenant=a",
			wantUri:      "https://idp.example.com/device?tenant=a",
			wantComplete: "https://idp.example.com/device?tenant=a&userCode=123456789",
			prefix:       true,
		},
		{
			name:         "relative path with query",
			url:          "/device?tenant=a",
			wantUri:      "https://idp.example.com/device?tenant=a",
			wantComplete: "https://idp.example.com/device?tenant=a&userCode=123456789",
			prefix:       true,
		},
		{
			name:         "keys are sorted",
			url:          "https://idp.example.com/device?z=1",
			wantUri:      "https://idp.example.com/device?z=1",
			wantComplete: "https://idp.example.com/device?userCode=123456789&z=1",
		},
		{
			name:         "same parameter is replaced",
			url:          "https://idp.example.com/device?userCode=old",
			wantUri:      "https://idp.example.com/device?userCode=old",
			wantComplete: "https://idp.example.com/device?userCode=123456789",
		},
		{
			name:         "fragment is kept",
			url:          "https://idp.example.com/device#top",
			wantUri:      "https://idp.example.com/device#top",
			wantComplete: "https://idp.example.com/device?userCode=123456789#top",
		},
		{
			name:         "malformed query falls back to appending with ampersand",
			url:          "https://idp.example.com/device?a=%zz",
			wantUri:      "https://idp.example.com/device?a=%zz",
			wantComplete: "https://idp.example.com/device?a=%zz&userCode=123456789",
			prefix:       true,
		},
		{
			name:         "semicolon separator falls back to appending with ampersand",
			url:          "https://idp.example.com/device?a=1;b=2",
			wantUri:      "https://idp.example.com/device?a=1;b=2",
			wantComplete: "https://idp.example.com/device?a=1;b=2&userCode=123456789",
			prefix:       true,
		},
		{
			name:         "malformed query fallback inserts before fragment",
			url:          "https://idp.example.com/device?a=%zz#top",
			wantUri:      "https://idp.example.com/device?a=%zz#top",
			wantComplete: "https://idp.example.com/device?a=%zz&userCode=123456789#top",
		},
		{
			name:         "unparsable uri with query falls back to appending with ampersand",
			url:          "https://idp.example.com/%zz?tenant=a",
			wantUri:      "https://idp.example.com/%zz?tenant=a",
			wantComplete: "https://idp.example.com/%zz?tenant=a&userCode=123456789",
			prefix:       true,
		},
		{
			name:         "fallback keeps same parameter and appends another",
			url:          "https://idp.example.com/device?userCode=%zz",
			wantUri:      "https://idp.example.com/device?userCode=%zz",
			wantComplete: "https://idp.example.com/device?userCode=%zz&userCode=123456789",
			prefix:       true,
		},
		{
			name:         "fallback ignores question mark after fragment",
			url:          "https://idp.example.com/%zz#x?y",
			wantUri:      "https://idp.example.com/%zz#x?y",
			wantComplete: "https://idp.example.com/%zz?userCode=123456789#x?y",
		},
		{
			name:         "unparsable uri falls back to concatenation",
			url:          "https://idp.example.com/%zz",
			wantUri:      "https://idp.example.com/%zz",
			wantComplete: "https://idp.example.com/%zz?userCode=123456789",
		},
		{
			name:         "unparsable uri with fragment inserts before fragment",
			url:          "https://idp.example.com/%zz#top",
			wantUri:      "https://idp.example.com/%zz#top",
			wantComplete: "https://idp.example.com/%zz?userCode=123456789#top",
		},
		{
			name:         "fallback splits at first hash",
			url:          "https://idp.example.com/%zz#a#b",
			wantUri:      "https://idp.example.com/%zz#a#b",
			wantComplete: "https://idp.example.com/%zz?userCode=123456789#a#b",
		},
		{
			name:         "fallback keeps empty fragment",
			url:          "https://idp.example.com/%zz#",
			wantUri:      "https://idp.example.com/%zz#",
			wantComplete: "https://idp.example.com/%zz?userCode=123456789#",
		},
		{
			name:         "malformed fragment inserts before fragment",
			url:          "https://idp.example.com/device#%zz",
			wantUri:      "https://idp.example.com/device#%zz",
			wantComplete: "https://idp.example.com/device?userCode=123456789#%zz",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceGeneratorFixture()
			f.options.UserInteraction.DeviceVerificationUrl = tc.url
			g, result := f.handle(t)

			response, err := g.Handle(context.Background(), result, "https://idp.example.com")
			if err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if response.VerificationUri != tc.wantUri {
				t.Fatalf("verification_uri = %q, want %q", response.VerificationUri, tc.wantUri)
			}
			if response.VerificationUriComplete != tc.wantComplete {
				t.Fatalf("verification_uri_complete = %q, want %q", response.VerificationUriComplete, tc.wantComplete)
			}
			if tc.prefix && !strings.HasPrefix(response.VerificationUriComplete, response.VerificationUri) {
				t.Fatalf("verification_uri_complete %q does not start with verification_uri %q", response.VerificationUriComplete, response.VerificationUri)
			}
		})
	}
}

func TestDeviceAuthorizationResponseVerificationUriCompleteOmittedForBlankParameter(t *testing.T) {
	f := newDeviceGeneratorFixture()
	f.options.UserInteraction.DeviceVerificationUserCodeParameter = "  "
	g, result := f.handle(t)

	response, err := g.Handle(context.Background(), result, "https://idp.example.com")
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if response.VerificationUriComplete != "" {
		t.Fatalf("verification_uri_complete = %q, want empty", response.VerificationUriComplete)
	}
}

func TestDeviceAuthorizationResponseInterval(t *testing.T) {
	cases := []struct {
		name            string
		pollingInterval *int
		want            int
	}{
		{name: "client override", pollingInterval: intPtr(2), want: 2},
		{name: "client zero is adopted", pollingInterval: intPtr(0), want: 0},
		{name: "client unset falls back to server default", pollingInterval: nil, want: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceGeneratorFixture()
			f.client.PollingInterval = tc.pollingInterval
			g, result := f.handle(t)

			response, err := g.Handle(context.Background(), result, "https://idp.example.com")
			if err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if response.Interval != tc.want {
				t.Fatalf("interval = %d, want %d", response.Interval, tc.want)
			}
		})
	}
}
