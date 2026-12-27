// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/keymgmt"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

// untouchedRecordStore fails the test when the key store is accessed.
type untouchedRecordStore struct {
	keymgmt.RecordStore
	t *testing.T
}

func (s untouchedRecordStore) List(context.Context) ([]*keymgmt.Record, error) {
	s.t.Error("the key store was read")
	return nil, nil
}

// unreadSigningStore fails the test when its credential is read.
type unreadSigningStore struct{ t *testing.T }

func (s unreadSigningStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	s.t.Error("the signing credential was read")
	return nil, nil
}

// lossyProtection returns less than it was given.
type lossyProtection struct{}

func (p lossyProtection) Create(string) dp.DataProtector      { return p }
func (lossyProtection) Protect(data []byte) []byte            { return data[:len(data)/2] }
func (lossyProtection) Unprotect(data []byte) ([]byte, error) { return data, nil }

func aeadProtection(t *testing.T) dp.DataProtectionProvider {
	t.Helper()
	provider, err := services_impl.NewAEADDataProtectionProvider(dataProtectionTestKey(9))
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// managedKeysCase is one configuration with key management enabled for ES256.
type managedKeysCase struct {
	injectStore bool
	configure   func(*testing.T, *Root, *ServerConfig, *config_options.KeyManagementOptions)
	// failsWith lists texts of the panic; empty means that Freeze succeeds.
	failsWith []string
	absent    []string
	// warns lists texts of warnings that have to appear once each.
	warns []string
}

// keyManagementWarnings are the warnings Freeze has about key management.
var keyManagementWarnings = []string{"kept in memory only", "AllowUnencryptedKeys is set", "stop soon after the key store", unmetClientText, unmetResourceText}

func (tc managedKeysCase) run(t *testing.T) {
	root, cfg, out := newDataProtectionRoot(t)
	if tc.injectStore {
		cfg.SetRecordStoreProvider(func() keymgmt.RecordStore {
			t.Error("Freeze called the key store provider")
			return nil
		})
	}
	options := godi.GetRequired[*config_options.WicketOptions](root).KeyManagement
	options.Enabled = true
	options.AllowedAlgorithms = []string{keymgmt.AlgES256}
	options.DefaultAlgorithm = keymgmt.AlgES256
	if tc.configure != nil {
		tc.configure(t, root, cfg, options)
	}
	if len(tc.failsWith) > 0 {
		text := panicText(t, cfg.Freeze)
		if !strings.HasPrefix(text, "key management cannot be served: ") {
			t.Fatalf("panic text %q", text)
		}
		for _, want := range tc.failsWith {
			if !strings.Contains(text, want) {
				t.Errorf("panic text %q lacks %q", text, want)
			}
		}
		for _, absent := range tc.absent {
			if strings.Contains(text, absent) {
				t.Errorf("panic text %q holds %q", text, absent)
			}
		}
		if cfg.KeyManagementEnabled() || root.Ptr_Manager().Enabled() {
			t.Error("key management is enabled after a failed Freeze")
		}
		return
	}
	cfg.Freeze()
	if !cfg.KeyManagementEnabled() || !root.Ptr_Manager().Enabled() {
		t.Error("key management is not enabled")
	}
	for _, misleading := range []string{"no signing credential configured", "no validation key configured"} {
		if strings.Contains(out.String(), misleading) {
			t.Errorf("Freeze warns %q although keys are managed automatically: %s", misleading, out)
		}
	}
	for _, warning := range keyManagementWarnings {
		want := 0
		if slices.Contains(tc.warns, warning) {
			want = 1
		}
		if got := strings.Count(out.String(), warning); got != want {
			t.Errorf("warning %q appears %d times, want %d, in %s", warning, got, want, out)
		}
	}
}

func fixedKey(_ *testing.T, _ *Root, cfg *ServerConfig, _ *config_options.KeyManagementOptions) {
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(1))
}

func TestFreezeChecksHowPrivateKeysAreKept(t *testing.T) {
	t.Parallel()

	const (
		encodes = "only encodes"
		random  = "call SetDataProtectionKey with a key shared by every instance"
		broken  = "does not return the data it protected"
	)
	for name, tc := range map[string]managedKeysCase{
		"shared key": {injectStore: true, configure: fixedKey},
		"encrypting protector": {injectStore: true, configure: func(t *testing.T, _ *Root, _ *ServerConfig, options *config_options.KeyManagementOptions) {
			options.Protector = aeadProtection(t)
		}},
		"encrypting protector beside a random data protection key": {injectStore: true, configure: func(t *testing.T, _ *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			cfg.EnableDataProtection()
			options.Protector = aeadProtection(t)
		}},
		"no data protection": {injectStore: true, failsWith: []string{encodes, "EnableDataProtection", "SetDataProtectionKey", "KeyManagement.Protector", "AllowUnencryptedKeys"}, absent: []string{random}},
		"encoding protector": {injectStore: true, failsWith: []string{encodes}, configure: func(t *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			fixedKey(t, root, cfg, options)
			options.Protector = services_impl.NewDataProtectionProvider()
		}},
		"encoding accepted": {injectStore: true, warns: []string{"AllowUnencryptedKeys is set"}, configure: func(_ *testing.T, _ *Root, _ *ServerConfig, options *config_options.KeyManagementOptions) {
			options.AllowUnencryptedKeys = true
		}},
		"encoding accepted but not used": {injectStore: true, configure: func(t *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			fixedKey(t, root, cfg, options)
			options.AllowUnencryptedKeys = true
		}},
		"random key": {injectStore: true, failsWith: []string{random, "do not inject a key store in development"}, absent: []string{encodes}, configure: func(_ *testing.T, _ *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			cfg.EnableDataProtection()
			options.AllowUnencryptedKeys = true
		}},
		"container binding with a random key as the protector": {injectStore: true, failsWith: []string{random}, configure: func(_ *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			cfg.EnableDataProtection()
			options.Protector = root.DataProtectionProvider()
		}},
		"container binding with a shared key as the protector": {injectStore: true, configure: func(t *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			fixedKey(t, root, cfg, options)
			options.Protector = root.DataProtectionProvider()
		}},
		"lossy protector": {injectStore: true, failsWith: []string{broken}, configure: func(_ *testing.T, _ *Root, _ *ServerConfig, options *config_options.KeyManagementOptions) {
			options.Protector = lossyProtection{}
		}},
		"in memory, encoding": {warns: []string{"kept in memory only"}},
		"in memory, random key": {warns: []string{"kept in memory only"}, configure: func(_ *testing.T, _ *Root, cfg *ServerConfig, _ *config_options.KeyManagementOptions) {
			cfg.EnableDataProtection()
		}},
		"in memory, lossy protector": {failsWith: []string{broken}, configure: func(_ *testing.T, _ *Root, _ *ServerConfig, options *config_options.KeyManagementOptions) {
			options.Protector = lossyProtection{}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}

	t.Run("encoding accepted in the high security profile", func(t *testing.T) {
		t.Parallel()
		root, cfg := highSecurityRoot(t)
		cfg.SetLogger(discardFreezeLogger())
		cfg.EnableHighSecurityProfile()
		enableHighSecurityPrerequisites(cfg)
		cfg.SetRecordStore(untouchedRecordStore{t: t})
		cfg.SetDataProtectionKey(dataProtectionTestKey(1))
		options := godi.GetRequired[*config_options.WicketOptions](root).KeyManagement
		options.Enabled = true
		options.AllowedAlgorithms = []string{keymgmt.AlgES256}
		options.DefaultAlgorithm = keymgmt.AlgES256
		options.Protector = services_impl.NewDataProtectionProvider()
		options.AllowUnencryptedKeys = true
		if text := panicText(t, cfg.Freeze); !strings.Contains(text, encodes) || !strings.Contains(text, "does not apply in the high security profile") {
			t.Fatalf("panic text %q", text)
		}
	})
}

func TestFreezeRefusesTwoSourcesOfSigningKeys(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]managedKeysCase{
		"signing credential": {
			injectStore: true,
			configure: func(t *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
				fixedKey(t, root, cfg, options)
				cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{nil, unreadSigningStore{t}})
			},
			failsWith: []string{"signing credential stores are configured as well", "remove them", "set KeyManagement.Enabled to false"},
		},
		"nil signing store": {
			injectStore: true,
			configure: func(t *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
				fixedKey(t, root, cfg, options)
				cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{nil})
			},
		},
		"validation keys only": {
			injectStore: true,
			configure: func(t *testing.T, root *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
				fixedKey(t, root, cfg, options)
				cfg.SetValidationKeysStores([]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore(nil)})
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}
}

func TestFreezeReportsEveryKeyManagementProblemAtOnce(t *testing.T) {
	t.Parallel()

	managedKeysCase{
		injectStore: true,
		configure: func(t *testing.T, _ *Root, cfg *ServerConfig, options *config_options.KeyManagementOptions) {
			options.AllowedAlgorithms = []string{"PS256"}
			options.CacheTTL = -time.Second
			cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{unreadSigningStore{t}})
		},
		failsWith: []string{`"PS256"`, `DefaultAlgorithm "ES256"`, "CacheTTL is negative", "only encodes", "signing credential stores are configured as well"},
		absent:    []string{"\n", keymgmt.ErrConfiguration.Error()},
	}.run(t)
	managedKeysCase{
		configure: func(_ *testing.T, _ *Root, _ *ServerConfig, options *config_options.KeyManagementOptions) {
			options.RotationInterval = time.Hour
			options.ActivationLeadTime = time.Hour
		},
		failsWith: []string{"ActivationLeadTime is not shorter than RotationInterval"},
	}.run(t)
}

func TestFreezeWarnsAboutShortBridgingAndAlgorithms(t *testing.T) {
	t.Parallel()

	client := func(id string, algorithms ...string) *storage_models.Client {
		c := storage_models.NewClient()
		c.ClientId = id
		c.AllowedIdentityTokenSigningAlgorithms = algorithms
		return c
	}
	resource := func(name string, algorithms ...string) *storage_models.ApiResource {
		r := storage_models.NewApiResource()
		r.Name = name
		r.AllowedAccessTokenSigningAlgorithms = algorithms
		return r
	}
	root, cfg, out := newDataProtectionRoot(t)
	cfg.SetRecordStore(untouchedRecordStore{t: t})
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(1))
	cfg.SetClients([]*storage_models.Client{nil, client("any"), client("fits", "RS256", "ES256"), client("rsa-client", "RS256")})
	cfg.SetApiResources([]*storage_models.ApiResource{nil, resource("fits", "ES256"), resource("rsa-resource", "RS256")})
	options := godi.GetRequired[*config_options.WicketOptions](root).KeyManagement
	options.Enabled = true
	options.AllowedAlgorithms = []string{keymgmt.AlgES256, keymgmt.AlgRS256}
	options.DefaultAlgorithm = keymgmt.AlgES256
	options.ActivationLeadTime = 5 * time.Minute
	cfg.Freeze()

	for text, want := range map[string]int{
		"stop soon after the key store": 1,
		"period=5m0s":                   1,
		unmetClientText:                 1,
		"clientId=rsa-client":           1,
		"available=[ES256]":             2,
		unmetResourceText:               1,
		"apiResource=rsa-resource":      1,
	} {
		if got := strings.Count(out.String(), text); got != want {
			t.Errorf("%q appears %d times, want %d, in %s", text, got, want, out)
		}
	}
}

// A failed Freeze leaves the manager without configuration. The host may correct
// the options and call Freeze again; the setters stay closed, as after any
// failed Freeze.
func TestFreezeMayBeRepeatedAfterAKeyManagementFailure(t *testing.T) {
	t.Parallel()

	root, cfg, _ := newDataProtectionRoot(t)
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionTestKey(1))
	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.KeyManagement.Enabled = true
	options.KeyManagement.AllowedAlgorithms = []string{"PS256"}
	options.KeyManagement.DefaultAlgorithm = "PS256"
	if text := panicText(t, cfg.Freeze); !strings.Contains(text, "PS256") {
		t.Fatalf("panic text %q", text)
	}
	manager := root.Ptr_Manager()
	if got, err := manager.SigningCandidates(context.Background()); got != nil || err != nil {
		t.Errorf("SigningCandidates after the failure = %v, %v; want nothing", got, err)
	}
	if text := panicText(t, func() { cfg.SetRecordStore(nil) }); text != "SetRecordStore must not be called after Freeze" {
		t.Errorf("panic text %q", text)
	}

	options.KeyManagement.AllowedAlgorithms = []string{keymgmt.AlgES256}
	options.KeyManagement.DefaultAlgorithm = keymgmt.AlgES256
	cfg.Freeze()
	candidates, err := manager.SigningCandidates(context.Background())
	if err != nil || len(candidates) != 1 || candidates[0].Credential.Algorithm != keymgmt.AlgES256 {
		t.Errorf("SigningCandidates after the correction = %v, %v", candidates, err)
	}

	// The first successful Freeze counts.
	options.KeyManagement.AllowedAlgorithms = []string{"PS256"}
	cfg.Freeze()
	if got := manager.AllowedAlgorithms(); !slices.Equal(got, []string{keymgmt.AlgES256}) {
		t.Errorf("allowed algorithms after a repeated Freeze: %v", got)
	}
}

// A later step of Freeze that fails leaves the manager disabled as well.
func TestLaterFreezeFailureLeavesKeyManagementOff(t *testing.T) {
	t.Parallel()

	root, cfg, _ := newDataProtectionRoot(t)
	cfg.EnableDPoP(dpop.Options{})
	godi.GetRequired[*config_options.WicketOptions](root).KeyManagement.Enabled = true
	if text := panicText(t, cfg.Freeze); strings.Contains(text, "key management") {
		t.Fatalf("panic text %q, want one of a later step", text)
	}
	manager := root.Ptr_Manager()
	if cfg.KeyManagementEnabled() || manager.Enabled() {
		t.Error("key management is enabled after a failed Freeze")
	}
	if got, err := manager.SigningCandidates(context.Background()); got != nil || err != nil {
		t.Errorf("SigningCandidates = %v, %v; want nothing", got, err)
	}
}

// Nothing about key management is checked, logged or accessed while it is off,
// whatever its other options say.
func TestDisabledKeyManagementIsNotChecked(t *testing.T) {
	t.Parallel()

	assemble := func(change func(*Root, *ServerConfig)) (*Root, *ServerConfig, *bytes.Buffer) {
		root, cfg, _ := newDataProtectionRoot(t)
		out := &bytes.Buffer{}
		cfg.SetLogger(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return attr
		}})))
		cfg.SetRecordStore(untouchedRecordStore{t: t})
		cfg.EnableDataProtection()
		signing := &countingSigningStore{}
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{signing})
		change(root, cfg)
		cfg.Freeze()
		if reads := signing.reads.Load(); reads != 1 {
			t.Errorf("the signing credential of the host was read %d times, want once", reads)
		}
		return root, cfg, out
	}
	_, _, plain := assemble(func(*Root, *ServerConfig) {})
	for name, change := range map[string]func(*config_options.WicketOptions){
		"other options set": func(options *config_options.WicketOptions) {
			options.KeyManagement.AllowedAlgorithms = []string{"PS256"}
			options.KeyManagement.CacheTTL = -1
			options.KeyManagement.Protector = lossyProtection{}
			options.KeyManagement.AllowUnencryptedKeys = true
		},
		"no options": func(options *config_options.WicketOptions) { options.KeyManagement = nil },
	} {
		root, cfg, out := assemble(func(root *Root, _ *ServerConfig) {
			change(godi.GetRequired[*config_options.WicketOptions](root))
		})
		if out.String() != plain.String() {
			t.Errorf("%s: Freeze logged %q, want %q", name, out, plain)
		}
		manager := root.Ptr_Manager()
		if cfg.KeyManagementEnabled() || manager.Enabled() {
			t.Errorf("%s: key management is enabled", name)
		}
		if got, err := manager.ValidationKeys(context.Background()); got != nil || err != nil {
			t.Errorf("%s: ValidationKeys = %v, %v; want nothing", name, got, err)
		}
	}
}

// What the host accepted in Freeze is not reported again as an error when the
// first key is created.
func TestAcceptedProtectionIsNotReportedAsAnError(t *testing.T) {
	t.Parallel()

	root, cfg, out := newDataProtectionRoot(t)
	options := godi.GetRequired[*config_options.WicketOptions](root).KeyManagement
	options.Enabled = true
	cfg.Freeze()
	if _, err := root.Ptr_Manager().SigningCandidates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := root.Ptr_Manager().Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "level=ERROR") {
		t.Errorf("logged %s", out)
	}
}
