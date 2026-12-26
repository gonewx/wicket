// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/internal/handlekey"
	sessionpkg "github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// handleStores inject each store of handles in both forms, in the order the
// message of Freeze lists them.
var handleStores = []struct {
	name             string
	set, setProvider func(*ServerConfig)
}{
	{
		"authorization code store",
		func(c *ServerConfig) { c.SetAuthorizationCodeStore(storage_impl.NewAuthorizationCodeStore()) },
		func(c *ServerConfig) {
			c.SetAuthorizationCodeStoreProvider(func() storage.AuthorizationCodeStore { return nil })
		},
	},
	{
		"refresh token store",
		func(c *ServerConfig) { c.SetRefreshTokenStore(storage_impl.NewRefreshTokenStore()) },
		func(c *ServerConfig) {
			c.SetRefreshTokenStoreProvider(func() storage.RefreshTokenStore { return nil })
		},
	},
	{
		"reference token store",
		func(c *ServerConfig) { c.SetReferenceTokenStore(storage_impl.NewReferenceTokenStore()) },
		func(c *ServerConfig) {
			c.SetReferenceTokenStoreProvider(func() storage.ReferenceTokenStore { return nil })
		},
	},
	{
		"device flow store",
		func(c *ServerConfig) { c.SetDeviceFlowStore(storage_memory.NewMemoryDeviceFlowStore()) },
		func(c *ServerConfig) {
			c.SetDeviceFlowStoreProvider(func() storage.DeviceFlowStore { return nil })
		},
	},
}

var handleStorageChoices = map[string]storage.HandleStorage{
	"HandleStorageHashed":     storage.HandleStorageHashed,
	"HandleStorageRaw":        storage.HandleStorageRaw,
	"HandleStorageHashedOnly": storage.HandleStorageHashedOnly,
}

// handleStorageNotChosen is the message of Freeze for the injected stores.
func handleStorageNotChosen(stores string) string {
	return "handle storage not chosen, but the host injected: " + stores + `.
Call ServerConfig.SetHandleStorage before Freeze:
- new deployment, the stores hold no grants: storage.HandleStorageHashedOnly
- existing deployment, every instance of v0.25.0 or earlier is stopped before this one starts: storage.HandleStorageHashed
- existing deployment, rolling update (also with a single replica), two steps:
  1. deploy this version with storage.HandleStorageRaw to every instance
  2. once no instance of v0.25.0 or earlier is running, change to storage.HandleStorageHashed and deploy again
While v0.25.0 or earlier runs next to HandleStorageHashed it misses revocations and refresh token reuse.`
}

func TestFreezeRequiresHandleStorage(t *testing.T) {
	t.Parallel()

	newConfig := func() *ServerConfig {
		config := NewServerConfig()
		config.SetLogger(discardFreezeLogger())
		config.AllowInMemoryFallback()
		return config
	}
	for _, store := range handleStores {
		for form, inject := range map[string]func(*ServerConfig){"store": store.set, "provider": store.setProvider} {
			t.Run(store.name+" as "+form, func(t *testing.T) {
				t.Parallel()

				config := newConfig()
				inject(config)
				if got, want := panicText(t, config.Freeze), handleStorageNotChosen(store.name); got != want {
					t.Errorf("Freeze failed with\n%s\nwant\n%s", got, want)
				}
				for name, choice := range handleStorageChoices {
					config := newConfig()
					inject(config)
					config.SetHandleStorage(choice)
					config.Freeze()
					if config.HandleStorage() != choice {
						t.Errorf("%s was not kept", name)
					}
				}
			})
		}
	}

	t.Run("several stores", func(t *testing.T) {
		t.Parallel()

		config := newConfig()
		for _, store := range handleStores {
			store.set(config)
		}
		want := handleStorageNotChosen("authorization code store, refresh token store, reference token store, device flow store")
		if got := panicText(t, config.Freeze); got != want {
			t.Errorf("Freeze failed with\n%s\nwant\n%s", got, want)
		}
	})

	t.Run("in-memory stores only", func(t *testing.T) {
		t.Parallel()

		config := newConfig()
		config.Freeze()
		if config.HandleStorage() != storage.HandleStorageHashed {
			t.Errorf("handle storage %d, want the hashed one", config.HandleStorage())
		}
	})

	t.Run("other stores only", func(t *testing.T) {
		t.Parallel()

		config := newConfig()
		config.SetUserConsentStore(storage_impl.NewUserConsentStore())
		config.SetPersistedGrantStore(storage_memory.NewMemoryPersistedGrantStore())
		config.SetBackchannelAuthenticationRequestStore(storage_memory.NewMemoryBackchannelAuthenticationRequestStore())
		config.SetSessionStore(sessionpkg.NewMemoryStore(fixedClock{at: time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)}))
		config.Freeze()
	})

	// The message comes before that of any other store check, so that a host
	// that updates sees it first.
	for name, demand := range map[string]func(*ServerConfig){
		"missing stores": func(*ServerConfig) {},
		"DPoP nonce key": func(c *ServerConfig) {
			c.EnableDPoP(dpop.Options{RequireNonce: true})
			c.SetDPoPNonceKeys(failingNonceKeys{})
		},
		"replay registry": func(c *ServerConfig) { c.EnableDPoP(dpop.Options{}) },
		"client store":    func(c *ServerConfig) { c.SetClientStore(clientStoreWithoutOrigins{}) },
	} {
		t.Run("before "+name, func(t *testing.T) {
			t.Parallel()

			config := NewServerConfig()
			config.SetLogger(discardFreezeLogger())
			demand(config)
			control := panicText(t, config.Freeze)
			if strings.Contains(control, "handle storage") {
				t.Fatalf("without a store of handles Freeze failed with %q", control)
			}

			config = NewServerConfig()
			config.SetLogger(discardFreezeLogger())
			demand(config)
			config.SetRefreshTokenStore(storage_impl.NewRefreshTokenStore())
			if got := panicText(t, config.Freeze); got != handleStorageNotChosen("refresh token store") {
				t.Errorf("Freeze failed with\n%s", got)
			}
		})
	}
}

// clientStoreWithoutOrigins lacks the origin lookup Freeze demands.
type clientStoreWithoutOrigins struct{ storage.ClientStore }

func TestSetHandleStorageRefusesUndeclaredValues(t *testing.T) {
	t.Parallel()

	for _, value := range []storage.HandleStorage{-1, storage.HandleStorageHashedOnly + 1} {
		config := NewServerConfig()
		if got, want := panicText(t, func() { config.SetHandleStorage(value) }), fmt.Sprintf("SetHandleStorage: undeclared value %d", value); got != want {
			t.Errorf("panic %q, want %q", got, want)
		}
	}
}

func TestRawHandleStorageWarns(t *testing.T) {
	t.Parallel()

	for name, choice := range handleStorageChoices {
		config := NewServerConfig()
		logger, out := bufferLogger(slog.LevelDebug)
		config.SetLogger(logger)
		config.AllowInMemoryFallback()
		config.SetHandleStorage(choice)
		config.Freeze()

		var lines []string
		for line := range strings.Lines(out.String()) {
			if strings.Contains(line, "stored under their handles") {
				lines = append(lines, line)
			}
		}
		want := 0
		if choice == storage.HandleStorageRaw {
			want = 1
		}
		if len(lines) != want {
			t.Fatalf("%s: %d warnings, want %d:\n%s", name, len(lines), want, out)
		}
		if want == 1 && (!strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "storage.HandleStorageHashed")) {
			t.Errorf("%s: warning %q", name, lines[0])
		}
	}
}

// movingClock is a clock the test sets.
type movingClock struct{ at time.Time }

func (c *movingClock) Now() time.Time { return c.at }

func TestUnhashedHandleNotice(t *testing.T) {
	t.Parallel()

	logger, out := bufferLogger(slog.LevelDebug)
	clock := &movingClock{at: time.Date(2026, 8, 7, 12, 0, 0, 0, time.UTC)}
	notice := &unhashedHandleNotice{logger: logger, clock: clock}
	const message = "Grant stored under its unhashed handle was used"
	expect := func(what string, kinds ...storage.HandleKind) {
		t.Helper()
		var want strings.Builder
		for _, kind := range kinds {
			fmt.Fprintf(&want, "level=INFO msg=%q kind=%s\n", message, kind)
		}
		var got strings.Builder
		for line := range strings.Lines(out.String()) {
			_, rest, _ := strings.Cut(line, " ")
			got.WriteString(rest)
		}
		out.Reset()
		if got.String() != want.String() {
			t.Errorf("%s: logged\n%swant\n%s", what, &got, &want)
		}
	}

	notice.found(storage.HandleKindRefreshToken)
	notice.found(storage.HandleKindRefreshToken)
	notice.found(storage.HandleKindReferenceToken)
	expect("at first", storage.HandleKindRefreshToken, storage.HandleKindReferenceToken)
	clock.at = clock.at.Add(time.Hour - time.Second)
	notice.found(storage.HandleKindRefreshToken)
	notice.found(storage.HandleKindAuthorizationCode)
	expect("within the hour", storage.HandleKindAuthorizationCode)
	clock.at = clock.at.Add(time.Second)
	notice.found(storage.HandleKindRefreshToken)
	notice.found(storage.HandleKindAuthorizationCode)
	expect("after an hour", storage.HandleKindRefreshToken)
	notice.found(storage.HandleKindUserCode)
	expect("for a user code")
}

// deviceFlowConfig returns a configuration whose user codes need a key: a
// device flow store of the host, and a client that may use the device flow.
func deviceFlowConfig(t *testing.T) (*ServerConfig, *config_options.WicketOptions, *storage_models.Client) {
	t.Helper()
	root, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	config := root.ServerConfig()
	config.AllowInMemoryFallback()
	config.SetDeviceFlowStore(storage_memory.NewMemoryDeviceFlowStore())
	config.SetHandleStorage(storage.HandleStorageHashed)
	client := storage_models.NewClient()
	client.ClientId = "device"
	if err := client.SetAllowedGrantTypes([]string{wicket.GrantTypeDeviceCode}); err != nil {
		t.Fatal(err)
	}
	config.SetClients([]*storage_models.Client{client})
	return config, godi.GetRequired[*config_options.WicketOptions](root), client
}

func TestUserCodeWithoutKeyWarns(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{7}, 32)
	for name, tc := range map[string]struct {
		change func(*ServerConfig, *config_options.WicketOptions, *storage_models.Client)
		warns  bool
	}{
		"static client": {func(*ServerConfig, *config_options.WicketOptions, *storage_models.Client) {}, true},
		"client store of the host": {func(c *ServerConfig, _ *config_options.WicketOptions, _ *storage_models.Client) {
			c.clientsProvider = nil
			c.SetClientStore(replayOriginClientStore{})
		}, true},
		"hashed keys only": {func(c *ServerConfig, _ *config_options.WicketOptions, _ *storage_models.Client) {
			c.SetHandleStorage(storage.HandleStorageHashedOnly)
		}, true},
		"random key of Freeze": {func(c *ServerConfig, _ *config_options.WicketOptions, _ *storage_models.Client) {
			c.EnableDataProtection()
		}, true},
		"key of the host": {func(c *ServerConfig, _ *config_options.WicketOptions, _ *storage_models.Client) {
			c.EnableDataProtection()
			c.SetDataProtectionKey(key)
		}, false},
		"raw handles": {func(c *ServerConfig, _ *config_options.WicketOptions, _ *storage_models.Client) {
			c.SetHandleStorage(storage.HandleStorageRaw)
		}, false},
		"in-memory device flow store": {func(c *ServerConfig, _ *config_options.WicketOptions, _ *storage_models.Client) {
			c.deviceFlowStoreProvider = nil
		}, false},
		"endpoint disabled": {func(_ *ServerConfig, o *config_options.WicketOptions, _ *storage_models.Client) {
			o.Endpoints.EnableDeviceAuthorizationEndpoint = false
		}, false},
		"no client for the device flow": {func(_ *ServerConfig, _ *config_options.WicketOptions, client *storage_models.Client) {
			if err := client.SetAllowedGrantTypes([]string{wicket.GrantTypeClientCredentials}); err != nil {
				panic(err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			config, options, client := deviceFlowConfig(t)
			logger, out := bufferLogger(slog.LevelDebug)
			config.SetLogger(logger)
			tc.change(config, options, client)
			config.Freeze()

			var lines []string
			for line := range strings.Lines(out.String()) {
				if strings.Contains(line, "user codes are stored under a hash without a key") {
					lines = append(lines, line)
				}
			}
			if !tc.warns {
				if len(lines) != 0 {
					t.Fatalf("warned: %s", lines)
				}
				return
			}
			if len(lines) != 1 {
				t.Fatalf("%d warnings, want 1:\n%s", len(lines), out)
			}
			for _, want := range []string{"level=WARN", "EnableDataProtection", "SetDataProtectionKey"} {
				if !strings.Contains(lines[0], want) {
					t.Errorf("warning %q lacks %s", lines[0], want)
				}
			}
		})
	}
}

func TestUserCodeKeyUsesHostKey(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{7}, 32)
	const deviceCode, userCode = "device-code-1", "123456789"
	keyed := storage.KeyedHandleKey(handlekey.UserCodeKey(key), storage.HandleKindUserCode, userCode)
	plain := storage.HandleKey(storage.HandleKindUserCode, userCode)
	for name, tc := range map[string]struct {
		configure func(*ServerConfig)
		want      string
	}{
		"key of the host": {func(c *ServerConfig) {
			c.EnableDataProtection()
			c.SetDataProtectionKey(key)
		}, keyed},
		"no key": {func(*ServerConfig) {}, plain},
		// Every instance generates another one.
		"random key of Freeze": {func(c *ServerConfig) { c.EnableDataProtection() }, plain},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root, err := NewRoot()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			config := root.ServerConfig()
			config.SetLogger(discardFreezeLogger())
			config.AllowInMemoryFallback()
			store := storage_memory.NewMemoryDeviceFlowStore()
			config.SetDeviceFlowStore(store)
			config.SetHandleStorage(storage.HandleStorageHashed)
			tc.configure(config)
			config.Freeze()

			resolved := godi.GetRequired[storage.DeviceFlowStore](root)
			if err := resolved.StoreDeviceAuthorization(t.Context(), deviceCode, userCode, &storage_models.DeviceCode{}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.FindByUserCode(t.Context(), tc.want); err != nil {
				t.Errorf("the user code is not under the expected key: %v", err)
			}
			if _, err := resolved.FindByUserCode(t.Context(), userCode); err != nil {
				t.Errorf("the user code is not found: %v", err)
			}
			if _, err := resolved.FindByUserCode(t.Context(), tc.want); !errors.Is(err, storage.ErrNotFound) {
				t.Errorf("the stored key answers %v", err)
			}
			// The key protects user codes only.
			if _, err := store.FindByDeviceCode(t.Context(), storage.HandleKey(storage.HandleKindDeviceCode, deviceCode)); err != nil {
				t.Errorf("the device code is not under its hash: %v", err)
			}
		})
	}
}
