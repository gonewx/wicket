// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/google"
	config_options "github.com/gonewx/wicket/config/options"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/keymgmt"
	core_models "github.com/gonewx/wicket/models"
	services_impl "github.com/gonewx/wicket/services/impl"
)

func dataProtectionTestKey(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, services_impl.DataProtectionKeyMinLength)
}

// newDataProtectionRoot returns a root that freezes with in-memory fallbacks
// and logs into the returned buffer.
func newDataProtectionRoot(t *testing.T) (*Root, *ServerConfig, *bytes.Buffer) {
	t.Helper()
	root, cfg := newAssertionRoot(t)
	logger, out := bufferLogger(slog.LevelDebug)
	cfg.SetLogger(logger)
	return root, cfg, out
}

func containerProtector(root *Root, purposes ...string) dp.DataProtector {
	protector := root.DataProtectionProvider().Create(purposes[0])
	for _, purpose := range purposes[1:] {
		protector = protector.Create(purpose)
	}
	return protector
}

func TestDataProtectionDisabledEncodesAsBefore(t *testing.T) {
	t.Parallel()
	root, cfg, out := newDataProtectionRoot(t)
	payload := []byte(`{"Data":{"SessionId":"sid"},"Created":1}`)
	want := []byte(base64.RawURLEncoding.EncodeToString(payload))
	before := containerProtector(root, "a", "b")

	if got := before.Protect(payload); !bytes.Equal(got, want) {
		t.Fatalf("before Freeze: Protect = %q, want %q", got, want)
	}
	cfg.Freeze()
	if cfg.DataProtectionEnabled() {
		t.Fatal("DataProtectionEnabled() = true without declaration")
	}
	for name, protector := range map[string]dp.DataProtector{"created before Freeze": before, "created after Freeze": containerProtector(root, "a", "b")} {
		if got := protector.Protect(payload); !bytes.Equal(got, want) {
			t.Fatalf("%s: Protect = %q, want %q", name, got, want)
		}
		if got, err := protector.Unprotect(want); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("%s: Unprotect = %q, %v", name, got, err)
		}
	}
	if !isDefaultDataProtectionProvider(root.DataProtectionProvider()) {
		t.Fatal("container provider does not count as the default while data protection is off")
	}
	requireDataProtectionOffWarning(t, out.String())
}

// requireDataProtectionOffWarning asserts that the only line about data
// protection in logs is the warning that it is off.
func requireDataProtectionOffWarning(t *testing.T, logs string) {
	t.Helper()
	var lines []string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, "data protection") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], dataProtectionOffWarning) {
		t.Fatalf("data protection log = %q, want exactly the warning that it is off", lines)
	}
}

func TestFreezeWarnsWithoutDataProtection(t *testing.T) {
	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	previousDefaultLogger := defaultLogger
	defaultLogger = func() *slog.Logger { return fallback }
	t.Cleanup(func() { defaultLogger = previousDefaultLogger })

	_, cfg, out := newDataProtectionRoot(t)
	cfg.Freeze()
	requireDataProtectionOffWarning(t, out.String())
	if strings.Contains(fallbackOut.String(), "data protection") {
		t.Fatalf("default logger = %q, want no data protection log next to the host logger", fallbackOut.String())
	}

	_, cfg = newAssertionRoot(t)
	cfg.Freeze()
	requireDataProtectionOffWarning(t, fallbackOut.String())

	_, cfg, out = newDataProtectionRoot(t)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(7))
	cfg.Freeze()
	if strings.Contains(out.String(), "data protection") {
		t.Fatalf("log = %q, want no data protection log while it is on", out.String())
	}
}

func TestDataProtectionWithHostKeySwitchesAtFreeze(t *testing.T) {
	t.Parallel()
	key := dataProtectionTestKey(7)
	root, cfg, out := newDataProtectionRoot(t)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(key)
	if !cfg.DataProtectionEnabled() {
		t.Fatal("DataProtectionEnabled() = false after EnableDataProtection")
	}
	payload := []byte("payload")
	before := containerProtector(root, "a", "b")
	if got := before.Protect(payload); string(got) != base64.RawURLEncoding.EncodeToString(payload) {
		t.Fatalf("before Freeze: Protect = %q, want the base64url encoding", got)
	}
	key[0] ^= 0xff // the configuration holds a copy
	cfg.Freeze()

	for name, protector := range map[string]dp.DataProtector{"created before Freeze": before, "created after Freeze": containerProtector(root, "a", "b")} {
		first := protector.Protect(payload)
		second := protector.Protect(payload)
		if bytes.Equal(first, second) {
			t.Fatalf("%s: two protections are equal", name)
		}
		if string(first) == base64.RawURLEncoding.EncodeToString(payload) {
			t.Fatalf("%s: Protect still encodes only", name)
		}
		if got, err := protector.Unprotect(first); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("%s: Unprotect = %q, %v", name, got, err)
		}
		if _, err := protector.Unprotect([]byte(base64.RawURLEncoding.EncodeToString(payload))); err == nil {
			t.Fatalf("%s: a base64url forgery was accepted", name)
		}
	}

	// Another configuration with the same key opens the payload; the
	// standalone provider with that key does, too.
	sealed := containerProtector(root, "a", "b").Protect(payload)
	other, otherCfg, _ := newDataProtectionRoot(t)
	otherCfg.EnableDataProtection()
	otherCfg.SetDataProtectionKey(dataProtectionTestKey(7))
	otherCfg.Freeze()
	if got, err := containerProtector(other, "a", "b").Unprotect(sealed); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("another configuration with the same key: %q, %v", got, err)
	}
	standalone, err := services_impl.NewAEADDataProtectionProvider(dataProtectionTestKey(7))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := standalone.Create("a").Create("b").Unprotect(sealed); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("standalone provider with the same key: %q, %v", got, err)
	}
	if _, err := containerProtector(other, "a.b").Unprotect(sealed); err == nil {
		t.Fatal("protector of purpose a.b opened a payload of the chain a, b")
	}

	if isDefaultDataProtectionProvider(root.DataProtectionProvider()) {
		t.Fatal("container provider counts as the default while data protection is on")
	}
	if strings.Contains(out.String(), "random key") {
		t.Fatalf("warning logged although the host set a key: %s", out.String())
	}
}

func TestDataProtectionWithoutKeyGeneratesRandomKeyAndWarns(t *testing.T) {
	t.Parallel()
	root, cfg, out := newDataProtectionRoot(t)
	cfg.EnableDataProtection()
	cfg.Freeze()

	log := out.String()
	if strings.Count(log, "random key") != 1 {
		t.Fatalf("log = %q, want one random key warning", log)
	}
	for _, want := range []string{"must share one key", "SetDataProtectionKey", "after a restart", "message handles", "pushed authorization payloads", "session cookies", "external login state", "keymgmt private key records"} {
		if !strings.Contains(log, want) {
			t.Fatalf("warning does not mention %q: %s", want, log)
		}
	}
	active := cfg.activeDataProtectionProvider()
	if active == nil {
		t.Fatal("no provider published")
	}
	sealed := containerProtector(root, "a").Protect([]byte("payload"))
	if got, err := active.Create("a").Unprotect(sealed); err != nil || string(got) != "payload" {
		t.Fatalf("container binding does not use the published provider: %q, %v", got, err)
	}

	// Resolving again keeps the key and does not warn again.
	cfg.resolveDataProtection()
	if cfg.activeDataProtectionProvider() != active {
		t.Fatal("a second resolution replaced the provider")
	}
	if strings.Count(out.String(), "random key") != 1 {
		t.Fatalf("a second resolution warned again: %s", out.String())
	}

	// Another configuration without a key cannot open the payload.
	other, otherCfg, _ := newDataProtectionRoot(t)
	otherCfg.EnableDataProtection()
	otherCfg.Freeze()
	if _, err := containerProtector(other, "a").Unprotect(sealed); err == nil {
		t.Fatal("two random keys opened each other's payloads")
	}
}

// TestDataProtectionWarningFallsBackToDefaultLogger replaces defaultLogger and
// slog.Default, so it must not run in parallel.
func TestDataProtectionWarningFallsBackToDefaultLogger(t *testing.T) {
	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	previousDefaultLogger := defaultLogger
	defaultLogger = func() *slog.Logger { return fallback }
	t.Cleanup(func() { defaultLogger = previousDefaultLogger })

	slogDefault, slogOut := bufferLogger(slog.LevelDebug)
	previous, previousWriter, previousFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slogDefault)
	t.Cleanup(func() {
		// SetDefault redirects the log package; restoring the default slog
		// handler does not undo that.
		slog.SetDefault(previous)
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	_, cfg := newAssertionRoot(t)
	cfg.EnableDataProtection()
	cfg.Freeze()
	if !strings.Contains(fallbackOut.String(), "random key") {
		t.Fatalf("default logger = %q, want the random key warning", fallbackOut.String())
	}
	if strings.Contains(slogOut.String(), "random key") {
		t.Fatalf("slog.Default = %q, want no random key warning", slogOut.String())
	}
}

// TestDataProtectionWarningGoesToHostLoggerNotDefaultLogger replaces
// defaultLogger, so it must not run in parallel.
func TestDataProtectionWarningGoesToHostLoggerNotDefaultLogger(t *testing.T) {
	fallback, fallbackOut := bufferLogger(slog.LevelDebug)
	previousDefaultLogger := defaultLogger
	defaultLogger = func() *slog.Logger { return fallback }
	t.Cleanup(func() { defaultLogger = previousDefaultLogger })

	_, cfg, out := newDataProtectionRoot(t)
	cfg.EnableDataProtection()
	cfg.Freeze()
	if !strings.Contains(out.String(), "random key") {
		t.Fatalf("host logger = %q, want the random key warning", out.String())
	}
	if strings.Contains(fallbackOut.String(), "random key") {
		t.Fatalf("default logger = %q, want no random key warning", fallbackOut.String())
	}
}

func TestHighSecurityProfileForcesDataProtection(t *testing.T) {
	t.Parallel()
	root, cfg := highSecurityRoot(t)
	logger, out := bufferLogger(slog.LevelDebug)
	cfg.SetLogger(logger)
	cfg.EnableHighSecurityProfile()
	enableHighSecurityPrerequisites(cfg)
	if !cfg.DataProtectionEnabled() {
		t.Fatal("DataProtectionEnabled() = false with the high security profile")
	}
	cfg.Freeze()

	if cfg.activeDataProtectionProvider() == nil {
		t.Fatal("no provider published under the high security profile")
	}
	if !strings.Contains(out.String(), "random key") {
		t.Fatalf("log = %q, want the random key warning", out.String())
	}
	payload := []byte("payload")
	sealed := containerProtector(root, "a").Protect(payload)
	if string(sealed) == base64.RawURLEncoding.EncodeToString(payload) {
		t.Fatal("container binding still encodes only under the high security profile")
	}
	if got, err := containerProtector(root, "a").Unprotect(sealed); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Unprotect = %q, %v", got, err)
	}

	// A host key is used when the profile forces data protection.
	keyed, keyedCfg := highSecurityRoot(t)
	keyedCfg.SetLogger(slog.New(slog.DiscardHandler))
	keyedCfg.EnableHighSecurityProfile()
	enableHighSecurityPrerequisites(keyedCfg)
	keyedCfg.SetDataProtectionKey(dataProtectionTestKey(3))
	keyedCfg.Freeze()
	standalone, _ := services_impl.NewAEADDataProtectionProvider(dataProtectionTestKey(3))
	if got, err := standalone.Create("a").Unprotect(containerProtector(keyed, "a").Protect(payload)); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("profile with a host key: %q, %v", got, err)
	}
}

func TestDataProtectionNilConfiguration(t *testing.T) {
	t.Parallel()
	var cfg *ServerConfig
	if cfg.DataProtectionEnabled() {
		t.Fatal("nil configuration reports data protection enabled")
	}
	if cfg.activeDataProtectionProvider() != nil {
		t.Fatal("nil configuration has an active provider")
	}
	if !isDefaultDataProtectionProvider((*containerDataProtectionProvider)(nil)) {
		t.Fatal("nil container provider does not count as the default")
	}
}

func TestDataProtectionSettersPanic(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 16, services_impl.DataProtectionKeyMinLength - 1} {
		_, cfg := newAssertionRoot(t)
		if text := panicText(t, func() { cfg.SetDataProtectionKey(make([]byte, n)) }); !strings.Contains(text, "at least 32 bytes") {
			t.Fatalf("key of %d bytes: panic %q", n, text)
		}
	}

	_, cfg := newAssertionRoot(t)
	cfg.Freeze()
	if text := panicText(t, cfg.EnableDataProtection); !strings.Contains(text, "after Freeze") {
		t.Fatalf("EnableDataProtection after Freeze: panic %q", text)
	}
	if text := panicText(t, func() { cfg.SetDataProtectionKey(dataProtectionTestKey(1)) }); !strings.Contains(text, "after Freeze") {
		t.Fatalf("SetDataProtectionKey after Freeze: panic %q", text)
	}

	_, keyOnly := newAssertionRoot(t)
	keyOnly.SetDataProtectionKey(dataProtectionTestKey(1))
	if text := panicText(t, keyOnly.Freeze); !strings.Contains(text, "data protection is not enabled") {
		t.Fatalf("key without data protection: panic %q", text)
	}
}

func TestContainerDataProtectionProviderOnProtectedSeams(t *testing.T) {
	t.Parallel()
	seams := map[string]func(*ServerConfig, dp.DataProtectionProvider){
		"pushed authorization": (*ServerConfig).SetPushedAuthorizationDataProtectionProvider,
		"session cookie":       (*ServerConfig).SetSessionCookieDataProtectionProvider,
	}
	for name, inject := range seams {
		t.Run(name+", data protection off", func(t *testing.T) {
			t.Parallel()
			root, cfg := newAssertionRoot(t)
			inject(cfg, root.DataProtectionProvider())
			if text := panicText(t, cfg.Freeze); !strings.Contains(text, "which only encodes") {
				t.Fatalf("panic %q, want the default provider rejection", text)
			}
		})
		t.Run(name+", data protection on", func(t *testing.T) {
			t.Parallel()
			root, cfg := newAssertionRoot(t)
			cfg.SetLogger(slog.New(slog.DiscardHandler))
			cfg.EnableDataProtection()
			inject(cfg, root.DataProtectionProvider())
			cfg.Freeze()
		})
	}

	root, cfg := newAssertionRoot(t)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(1))
	cfg.SetSessionCookieDataProtectionProvider(root.DataProtectionProvider())
	cfg.SetRevokeGrantsOnSessionSubjectChange(true)
	cfg.Freeze()
	protector, err := cfg.sessionCookieProtectorForFeature()
	if err != nil {
		t.Fatalf("session cookie protector from the protecting container provider: %v", err)
	}
	if got, err := protector.Unprotect(protector.Protect([]byte("sid"))); err != nil || string(got) != "sid" {
		t.Fatalf("session cookie protector round trip: %q, %v", got, err)
	}
}

func TestDataProtectionProtectsKeyRecordsAndMessageCookies(t *testing.T) {
	t.Parallel()
	root, cfg := newAssertionRoot(t)
	records := keymgmt.NewMemoryRecordStore()
	cfg.SetRecordStore(records)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(5))
	godi.GetRequired[*config_options.WicketOptions](root).KeyManagement.Enabled = true
	cfg.Freeze()

	record := pinnedKeyRecord(t, root, records)
	if plain, err := services_impl.NewDataProtectionProvider().Create("keymgmt.key-material").Unprotect(record.ProtectedPrivateMaterial); err == nil {
		if _, err := x509.ParsePKCS8PrivateKey(plain); err == nil {
			t.Fatal("key record written after Freeze is readable by the encoding provider")
		}
	}
	if _, err := containerProtector(root, "keymgmt.key-material").Unprotect(record.ProtectedPrivateMaterial); err != nil {
		t.Fatalf("container provider cannot unprotect the key record: %v", err)
	}

	value := pinnedMessageCookie(t, root)
	if plain, err := base64.RawURLEncoding.DecodeString(value); err != nil || bytes.Contains(plain, []byte("openid")) {
		t.Fatalf("message cookie written after Freeze is not sealed: %q, %v", plain, err)
	}
}

// TestDataProtectionSkipsUnreadableKeyRecords pins the upgrade path of a
// persistent record store: a key record written while data protection was
// off cannot be unprotected once it is on, so key management skips it and
// creates a new key instead of failing.
func TestDataProtectionSkipsUnreadableKeyRecords(t *testing.T) {
	t.Parallel()
	records := keymgmt.NewMemoryRecordStore()

	before, beforeCfg := newAssertionRoot(t)
	beforeCfg.SetRecordStore(records)
	beforeOptions := godi.GetRequired[*config_options.WicketOptions](before).KeyManagement
	beforeOptions.Enabled = true
	beforeOptions.AllowUnencryptedKeys = true
	beforeCfg.Freeze()
	old := pinnedKeyRecord(t, before, records)

	after, afterCfg := newAssertionRoot(t)
	afterCfg.SetLogger(slog.New(slog.DiscardHandler))
	afterCfg.SetRecordStore(records)
	afterCfg.EnableDataProtection()
	afterCfg.SetDataProtectionKey(dataProtectionTestKey(6))
	godi.GetRequired[*config_options.WicketOptions](after).KeyManagement.Enabled = true
	afterCfg.Freeze()
	manager := godi.GetRequired[*keymgmt.Manager](after)
	candidates, err := manager.SigningCandidates(context.Background())
	if err != nil {
		t.Fatalf("signing candidates with an unreadable record: %v", err)
	}
	stored, err := records.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("key records = %d, want the unreadable one and a new one", len(stored))
	}
	if len(candidates) != 1 {
		t.Fatalf("signing candidates = %d, want only the new key", len(candidates))
	}
	if stored[0].Handle == stored[1].Handle || (stored[0].Handle != old.Handle && stored[1].Handle != old.Handle) {
		t.Fatal("the unreadable record was not kept next to the new one")
	}
	kept, err := records.Get(context.Background(), old.Handle)
	if err != nil || kept.Phase != keymgmt.PhaseActive {
		t.Fatalf("the unreadable record = %+v, %v; want it still active", kept, err)
	}
	published, err := manager.ValidationKeys(context.Background())
	if err != nil || !slices.ContainsFunc(published, func(key *core_models.SecurityKeyInfo) bool { return key.KeyId == old.PublicID }) {
		t.Fatalf("published keys = %v, %v; want the unreadable one among them", published, err)
	}
}

// TestDataProtectionProtectsExternalLoginState pins that the external login
// (OAuth) state is sealed by the container binding once data protection is on.
func TestDataProtectionProtectsExternalLoginState(t *testing.T) {
	t.Parallel()
	root, cfg, _ := newDataProtectionRoot(t)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(3))
	cfg.Freeze()

	options := google.NewOptions()
	if err := godi.GetRequired[optspkg.PostConfigureOptions[*google.Options]](root).PostConfigure(wicket.GoogleAuthenticationScheme, options); err != nil {
		t.Fatal(err)
	}
	properties := auth.NewProperties()
	properties.Items["marker"] = "external-login-state"

	// The format encrypts the state with the key of a login, so start one.
	request, recorder := httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder()
	handler := google.NewHandler(fixedGoogleOptions{options}, slog.New(slog.DiscardHandler), services_impl.NewSystemClock())
	if err := handler.Initialize(request, recorder, auth.NewScheme(wicket.GoogleAuthenticationScheme, "google")); err != nil {
		t.Fatal(err)
	}
	if err := handler.GenerateCorrelationId(properties); err != nil {
		t.Fatal(err)
	}
	state, err := options.StateDataFormat().Protect(properties)
	if err != nil {
		t.Fatal(err)
	}
	cookie := recorder.Result().Cookies()[0]
	request.AddCookie(cookie)
	if got := handler.ReadState(options.StateDataFormat(), state); got == nil || got.Items["marker"] != "external-login-state" {
		t.Fatalf("state round trip = %+v", got)
	}

	// Remove that encryption: what is inside has to be protected as well.
	id, sealed, _ := strings.Cut(state, ".")
	data, errData := base64.RawURLEncoding.DecodeString(sealed)
	key, errKey := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err := errors.Join(errData, errKey); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], []byte(id+"."+wicket.GoogleAuthenticationScheme))
	if err != nil {
		t.Fatal(err)
	}
	protected, err := base64.StdEncoding.DecodeString(string(inner)) // the format's own transport encoding
	if err != nil {
		t.Fatal(err)
	}

	purpose := "wicket.Authentication.OAuth" + wicket.GoogleAuthenticationScheme + "v1"
	if plain, err := services_impl.NewDataProtectionProvider().Create(purpose).Unprotect(protected); err == nil && bytes.Contains(plain, []byte("external-login-state")) {
		t.Fatal("external login state is readable by the encoding provider")
	}
	plain, err := containerProtector(root, purpose).Unprotect(protected)
	if err != nil || !bytes.Contains(plain, []byte("external-login-state")) {
		t.Fatalf("container provider cannot unprotect the external login state: %q, %v", plain, err)
	}
}

// fixedGoogleOptions is an options monitor with one set of options.
type fixedGoogleOptions struct{ options *google.Options }

func (o fixedGoogleOptions) CurrentValue() (*google.Options, error) { return o.options, nil }

func (o fixedGoogleOptions) Get(string) (*google.Options, error) { return o.options, nil }
