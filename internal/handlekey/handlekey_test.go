// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlekey

import (
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/storagetest"
)

const handle = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"

func TestDecoratedStoresConform(t *testing.T) {
	for _, mode := range allModes {
		keys, name := keysIn(mode), modeName(mode)
		t.Run(name+"/authorization codes", func(t *testing.T) {
			storagetest.RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
				return NewAuthorizationCodeStore(storage_impl.NewAuthorizationCodeStore(), keys)
			}, storagetest.WithMay(true))
		})
		t.Run(name+"/refresh tokens", func(t *testing.T) {
			storagetest.RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
				return NewRefreshTokenStore(storage_impl.NewRefreshTokenStore(), keys)
			}, storagetest.WithMay(true))
		})
		t.Run(name+"/reference tokens", func(t *testing.T) {
			storagetest.RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
				return NewReferenceTokenStore(storage_impl.NewReferenceTokenStore(), keys)
			}, storagetest.WithMay(true))
		})
		t.Run(name+"/device flow", func(t *testing.T) {
			storagetest.RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore {
				return NewDeviceFlowStore(storage_memory.NewMemoryDeviceFlowStore(), keys)
			}, storagetest.WithMay(true))
		})
	}
}

func TestRecordsAreStoredUnderTheChosenKey(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, kind storage.HandleKind, mode storage.HandleStorage, decorate func(*table) operations) {
		rows := newTable()
		if err := decorate(rows).store(handle); err != nil {
			t.Fatal(err)
		}
		want := storage.HandleKey(kind, handle)
		if mode == storage.HandleStorageRaw {
			want = handle
		}
		if got := rows.keys(); !slices.Equal(got, []string{want}) {
			t.Fatalf("stored under %q, want %q", got, want)
		}
	})
}

// likeKey returns values a database may take for key.
func likeKey(key string) map[string]string {
	digest := key[len(storage.HandleKeyPrefix):]
	return map[string]string{
		"unchanged":        key,
		"upper case":       strings.ToUpper(key),
		"lower case":       strings.ToLower(key),
		"leading space":    " " + key,
		"trailing space":   key + "  ",
		"punctuation":      "wicket.h-1_" + digest,
		"no punctuation":   "wicketh1" + digest,
		"control":          key[:4] + "\x01" + key[4:],
		"trailing null":    key + "\x00",
		"full width":       "\xef\xbd\x97" + key[1:],
		"accent":           "w\xc3\xad" + key[2:],
		"combining accent": key[:1] + "\xcc\x81" + key[1:],
		"zero width":       key[:4] + "\xe2\x80\x8b" + key[4:],
	}
}

func TestStoredKeyIsNotAHandle(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, kind storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		key := storage.HandleKey(kind, handle)
		for name, value := range likeKey(key) {
			rows := newTable(key)
			store := decorate(rows)
			for operation, look := range store.lookups {
				if err := look(value); !errors.Is(err, storage.ErrNotFound) {
					t.Errorf("%s: %s = %v, want storage.ErrNotFound", name, operation, err)
				}
			}
			if store.remove != nil {
				if err := store.remove(value); err != nil {
					t.Errorf("%s: remove = %v", name, err)
				}
			}
			if called := rows.called(); slices.Contains(called, value) || slices.Contains(called, key) {
				t.Errorf("%s: the store was called with %q", name, called)
			}
			if err := store.lookups["read"](handle); err != nil {
				t.Errorf("%s: the handle is not found afterwards: %v", name, err)
			}
		}
		rows := newTable()
		for operation, look := range decorate(rows).lookups {
			if err := look(""); !errors.Is(err, storage.ErrNotFound) {
				t.Errorf("empty handle: %s = %v, want storage.ErrNotFound", operation, err)
			}
		}
		if slices.Contains(rows.called(), "") {
			t.Error("the store was called with an empty key")
		}
	})
}

func TestWrittenHandlesAreFound(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, kind storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		for _, value := range []string{"票据-1", "myWicket-H1-abc", "tab\there", "WICKETH1", storage.HandleKey(kind, handle)} {
			for name := range decorate(newTable()).lookups {
				rows := newTable()
				store := decorate(rows)
				if err := store.store(value); err != nil {
					t.Fatalf("%q: store: %v", value, err)
				}
				if got, want := rows.keys(), storage.HandleKey(kind, value); !slices.Equal(got, []string{want}) {
					t.Errorf("%q: stored under %q, want %q", value, got, want)
				}
				if err := store.lookups[name](value); err != nil {
					t.Errorf("%q: %s: %v", value, name, err)
				}
			}
			rows := newTable()
			store := decorate(rows)
			if store.remove == nil {
				continue
			}
			if err := errors.Join(store.store(value), store.remove(value)); err != nil {
				t.Fatalf("%q: store and remove: %v", value, err)
			}
			if left := rows.keys(); len(left) != 0 {
				t.Errorf("%q: %q is left after the removal", value, left)
			}
		}
	})
}

func TestUnhashedHandlesWithDotsAndSpacesAreFound(t *testing.T) {
	forEach(t, bothForms, func(t *testing.T, _ storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		for _, value := range []string{"partner.42", "partner 42", "~partner/42!"} {
			for name := range decorate(newTable()).lookups {
				if err := decorate(newTable(value)).lookups[name](value); err != nil {
					t.Errorf("%q: %s: %v", value, name, err)
				}
			}
		}
	})
}

func TestHashedOnlyIgnoresUnhashedRecords(t *testing.T) {
	forEach(t, []storage.HandleStorage{storage.HandleStorageHashedOnly}, func(t *testing.T, kind storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		for name := range decorate(newTable()).lookups {
			rows := newTable(handle)
			look := decorate(rows).lookups[name]
			if err := look(handle); !errors.Is(err, storage.ErrNotFound) {
				t.Errorf("%s of an unhashed record = %v, want storage.ErrNotFound", name, err)
			}
			rows.migrate(kind, handle)
			if err := look(handle); err != nil {
				t.Errorf("%s after the migration: %v", name, err)
			}
		}
	})
}

// A record moves from its handle to the hashed key before each of the calls an
// operation makes.
func TestMigrationBetweenLookups(t *testing.T) {
	forEach(t, bothForms, func(t *testing.T, kind storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		for step := range 4 {
			migrated := func() *table {
				rows := newTable(handle)
				rows.before = func(n int) {
					if n == step {
						rows.migrate(kind, handle)
					}
				}
				return rows
			}
			for name := range decorate(newTable()).lookups {
				if err := decorate(migrated()).lookups[name](handle); err != nil {
					t.Errorf("migrated before call %d: %s: %v", step, name, err)
				}
			}
			rows := migrated()
			if remove := decorate(rows).remove; remove != nil {
				if err := remove(handle); err != nil {
					t.Errorf("migrated before call %d: remove: %v", step, err)
				}
				if len(rows.keys()) != 0 {
					t.Errorf("migrated before call %d: the record is left after the removal", step)
				}
			}
		}
	})
}

func TestConcurrentMigration(t *testing.T) {
	forEach(t, bothForms, func(t *testing.T, kind storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		// atOnce runs the functions at the same time as the migration.
		atOnce := func(rows *table, run ...func()) {
			start := make(chan struct{})
			var group sync.WaitGroup
			for _, f := range append(run, func() { rows.migrate(kind, handle) }) {
				group.Go(func() { <-start; f() })
			}
			close(start)
			group.Wait()
		}
		for range 300 {
			for _, name := range []string{"read", "update"} {
				rows := newTable(handle)
				if look := decorate(rows).lookups[name]; look != nil {
					atOnce(rows, func() {
						if err := look(handle); err != nil {
							t.Errorf("%s: %v", name, err)
						}
					})
				}
			}

			rows := newTable(handle)
			if take := decorate(rows).lookups["take"]; take != nil {
				var results [3]error
				var takes []func()
				for i := range results {
					takes = append(takes, func() { results[i] = take(handle) })
				}
				atOnce(rows, takes...)
				taken := 0
				for _, err := range results {
					if err == nil {
						taken++
					} else if !errors.Is(err, storage.ErrNotFound) {
						t.Errorf("take: %v", err)
					}
				}
				if taken != 1 {
					t.Fatalf("%d of 3 takes succeeded, want 1", taken)
				}
			}

			rows = newTable(handle)
			if remove := decorate(rows).remove; remove != nil {
				atOnce(rows, func() {
					if err := remove(handle); err != nil {
						t.Errorf("remove: %v", err)
					}
				})
				if len(rows.keys()) != 0 {
					t.Fatal("the record is left after the removal")
				}
			}
		}
	})
}

func TestNilRecordIsNotFound(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, kind storage.HandleKind, mode storage.HandleStorage, decorate func(*table) operations) {
		silent := func(keys ...string) *table {
			rows := newTable(keys...)
			rows.silent = true
			return rows
		}
		for _, name := range []string{"read", "take"} {
			if decorate(silent()).lookups[name] == nil {
				continue
			}
			keys := []string{storage.HandleKey(kind, handle)}
			if mode != storage.HandleStorageHashedOnly {
				keys = append(keys, handle)
			}
			for _, key := range keys {
				if err := decorate(silent(key)).lookups[name](handle); err != nil {
					t.Errorf("%s of the record under %q: %v", name, key, err)
				}
			}
			if err := decorate(silent()).lookups[name](handle); !errors.Is(err, storage.ErrNotFound) {
				t.Errorf("%s without a record = %v, want storage.ErrNotFound", name, err)
			}
		}
	})
}

func TestStoreFailureDoesNotFallBack(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, _ storage.HandleKind, mode storage.HandleStorage, decorate func(*table) operations) {
		// refuse has the call failing fail and checks that it was the last.
		refuse := func(name string, failing int, operation func(operations) func(string) error) {
			rows := newTable()
			rows.failAt = failing
			if err := operation(decorate(rows))(handle); err != errStore {
				t.Errorf("%s failing in call %d = %v, want the error of the store", name, failing, err)
			}
			if got := len(rows.called()); got != failing+1 {
				t.Errorf("%s failing in call %d made %d calls", name, failing, got)
			}
		}
		calls := map[storage.HandleStorage]int{storage.HandleStorageHashed: 3, storage.HandleStorageRaw: 2, storage.HandleStorageHashedOnly: 1}[mode]
		for failing := range calls {
			for name := range decorate(newTable()).lookups {
				refuse(name, failing, func(store operations) func(string) error { return store.lookups[name] })
			}
			if failing < 2 && decorate(newTable()).remove != nil {
				refuse("remove", failing, func(store operations) func(string) error { return store.remove })
			}
		}
	})
}

// A version conflict is an answer about the record, not a miss.
func TestVersionConflictEndsTheUpdate(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, kind storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		key := storage.HandleKey(kind, handle)
		rows := newTable(key)
		rows.rows[key] = 7
		update := decorate(rows).lookups["update"]
		if update == nil {
			return
		}
		if err := update(handle); !errors.Is(err, storage.ErrVersionConflict) {
			t.Fatalf("update = %v, want storage.ErrVersionConflict", err)
		}
	})
}

// A take is one call to the store for the key that has the record, never a
// read followed by a removal, so the store alone decides how many of several
// takes succeed.
func TestTakeIsOneCallOnTheRecord(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, _ storage.HandleKind, _ storage.HandleStorage, decorate func(*table) operations) {
		rows := newTable()
		store := decorate(rows)
		take := store.lookups["take"]
		if take == nil {
			return
		}
		if err := errors.Join(store.store(handle), take(handle)); err != nil {
			t.Fatal(err)
		}
		if calls := rows.called(); len(calls) != 2 || calls[0] != calls[1] {
			t.Fatalf("store and take called the store with %q", calls)
		}
	})
}

func TestFoundUnhashedIsReported(t *testing.T) {
	forEach(t, allModes, func(t *testing.T, kind storage.HandleKind, mode storage.HandleStorage, _ func(*table) operations) {
		var reported []storage.HandleKind
		keys := keysIn(mode)
		keys.FoundUnhashed = func(kind storage.HandleKind) { reported = append(reported, kind) }
		for name := range kinds[kind](newTable(), keys).lookups {
			for _, key := range []string{handle, storage.HandleKey(kind, handle)} {
				var want []storage.HandleKind
				if key == handle && mode == storage.HandleStorageHashed {
					want = []storage.HandleKind{kind}
				}
				reported = nil
				_ = kinds[kind](newTable(key), keys).lookups[name](handle)
				if !slices.Equal(reported, want) {
					t.Errorf("%s of the record under %q reported %q, want %q", name, key, reported, want)
				}
			}
		}
	})
}

func TestUserCodeKeyDerivation(t *testing.T) {
	dataProtectionKey := make([]byte, 32)
	for i := range dataProtectionKey {
		dataProtectionKey[i] = byte(i)
	}
	if got, want := hex.EncodeToString(UserCodeKey(dataProtectionKey)), "d4ef14f59f31300bfec8e78f43813cadf64252d7bfdcdcb968bd5d7cd76aef46"; got != want {
		t.Fatalf("UserCodeKey = %s, want %s", got, want)
	}
	keys := keysIn(storage.HandleStorageHashed)
	keys.UserCodeKey = func() []byte { return UserCodeKey(dataProtectionKey) }
	for kind, decorate := range kinds {
		rows := newTable()
		if err := decorate(rows, keys).store("123456789"); err != nil {
			t.Fatal(err)
		}
		want := storage.HandleKey(kind, "123456789")
		if kind == storage.HandleKindUserCode {
			want = "wicketh1_J1UsKi5hLfqy7fKT-an_-2xfC5_km8ca9YvIuelH_ko"
		}
		if got := rows.keys(); !slices.Equal(got, []string{want}) {
			t.Errorf("%s stored under %q, want %q", kind, got, want)
		}
	}
}

// A port method that takes a handle has to be decorated. This test fails for a
// method that is in neither list.
func TestEveryStoreMethodIsClassified(t *testing.T) {
	byHandle := []string{
		"StoreAuthorizationCode", "GetAuthorizationCode", "TakeAuthorizationCode", "RemoveAuthorizationCode",
		"StoreRefreshToken", "GetRefreshToken", "UpdateRefreshToken", "RemoveRefreshToken",
		"StoreReferenceToken", "GetReferenceToken", "RemoveReferenceToken",
		"StoreDeviceAuthorization", "FindByUserCode", "FindByDeviceCode", "UpdateByUserCode", "TakeByDeviceCode", "RemoveByDeviceCode",
	}
	passedThrough := []string{
		"RemoveAuthorizationCodesByClient", "RemoveAuthorizationCodesBySession", "RemoveAuthorizationCodesBySubject", "RemoveAuthorizationCodesBySubjectAndClient",
		"RemoveRefreshTokensByClient", "RemoveRefreshTokensBySession", "RemoveOnlineRefreshTokensBySession", "RemoveRefreshTokensBySubject", "RemoveRefreshTokensBySubjectAndClient",
		"RemoveReferenceTokens", "RemoveReferenceTokensByClient", "RemoveReferenceTokensBySession", "RemoveReferenceTokensBySubject",
		"RemoveDeviceCodesBySession", "RemoveDeviceCodesBySubject", "RemoveDeviceCodesBySubjectAndClient",
		"RemoveExpired",
	}
	for _, port := range []reflect.Type{
		reflect.TypeFor[storage.AuthorizationCodeStore](), reflect.TypeFor[storage.RefreshTokenStore](),
		reflect.TypeFor[storage.ReferenceTokenStore](), reflect.TypeFor[storage.DeviceFlowStore](),
	} {
		for i := range port.NumMethod() {
			if name := port.Method(i).Name; !slices.Contains(byHandle, name) && !slices.Contains(passedThrough, name) {
				t.Errorf("%s.%s: does it take a handle?", port, name)
			}
		}
	}
}

type closableStore struct {
	storage.RefreshTokenStore
	closed int
}

func (c *closableStore) Close() error { c.closed++; return errStore }

func TestCloseReachesTheStore(t *testing.T) {
	inner := &closableStore{}
	if err := NewRefreshTokenStore(inner, keysIn(storage.HandleStorageHashed)).Close(); err != errStore || inner.closed != 1 {
		t.Fatalf("Close = %v after %d calls to the store", err, inner.closed)
	}
	if err := NewRefreshTokenStore(storage_impl.NewRefreshTokenStore(), keysIn(storage.HandleStorageHashed)).Close(); err != nil {
		t.Fatalf("Close without a closable store = %v", err)
	}
}
