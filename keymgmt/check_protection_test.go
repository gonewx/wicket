// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmt_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/services/impl"
)

// codec is a protection provider made of two functions.
type codec struct {
	protect   func([]byte) []byte
	unprotect func([]byte) ([]byte, error)
}

func (c codec) Create(string) dp.DataProtector        { return c }
func (c codec) Protect(data []byte) []byte            { return c.protect(data) }
func (c codec) Unprotect(data []byte) ([]byte, error) { return c.unprotect(data) }
func text(encode func([]byte) string) func([]byte) []byte {
	return func(b []byte) []byte { return []byte(encode(b)) }
}

// framed encodes prefix and data together, so the data starts at the byte
// offset given by the length of the prefix.
func framed(encoding *base64.Encoding, prefix string) codec {
	return codec{
		protect: func(b []byte) []byte {
			return []byte(`{"v":1,"data":"` + encoding.EncodeToString(append([]byte(prefix), b...)) + `"}`)
		},
		unprotect: func(b []byte) ([]byte, error) {
			inner := strings.TrimSuffix(strings.TrimPrefix(string(b), `{"v":1,"data":"`), `"}`)
			plain, err := encoding.DecodeString(inner)
			if err != nil {
				return nil, err
			}
			return plain[len(prefix):], nil
		},
	}
}

func TestCheckProtectionFindsEncodings(t *testing.T) {
	t.Parallel()

	identity := codec{
		protect:   func(b []byte) []byte { return b },
		unprotect: func(b []byte) ([]byte, error) { return b, nil },
	}
	reversible := map[string]dp.DataProtectionProvider{
		"unchanged": identity,
		"base64": codec{text(base64.StdEncoding.EncodeToString), func(b []byte) ([]byte, error) {
			return base64.StdEncoding.DecodeString(string(b))
		}},
		"base64url": impl.NewDataProtectionProvider(),
		"hexadecimal": codec{text(hex.EncodeToString), func(b []byte) ([]byte, error) {
			return hex.DecodeString(string(b))
		}},
		"upper case hexadecimal": codec{
			text(func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }),
			func(b []byte) ([]byte, error) { return hex.DecodeString(string(b)) },
		},
		"version prefix and base64": codec{
			func(b []byte) []byte { return []byte("v1." + base64.StdEncoding.EncodeToString(b)) },
			func(b []byte) ([]byte, error) { return base64.StdEncoding.DecodeString(string(b[3:])) },
		},
		"JSON field, no shift":           framed(base64.StdEncoding, ""),
		"JSON field, one byte shift":     framed(base64.StdEncoding, "a"),
		"JSON field, two byte shift":     framed(base64.StdEncoding, "ab"),
		"JSON field, url, one byte":      framed(base64.RawURLEncoding, "a"),
		"JSON field, url, two byte":      framed(base64.RawURLEncoding, "ab"),
		"JSON field, url, three and one": framed(base64.RawURLEncoding, "abcd"),
	}
	for name, provider := range reversible {
		// Several rounds: the check works on random data.
		for i := 0; i < 50; i++ {
			if err := keymgmt.CheckProtection(provider); !errors.Is(err, keymgmt.ErrProtectionReversible) {
				t.Errorf("%s: %v, want ErrProtectionReversible", name, err)
				break
			}
		}
	}
}

func TestCheckProtectionAcceptsEncryption(t *testing.T) {
	t.Parallel()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	provider, err := impl.NewAEADDataProtectionProvider(key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000; i++ {
		if err := keymgmt.CheckProtection(provider); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
}

func TestCheckProtectionRejectsUnusableProviders(t *testing.T) {
	t.Parallel()

	same := func(b []byte) []byte { return b }
	for name, provider := range map[string]dp.DataProtectionProvider{
		"none":                nil,
		"cannot recover":      codec{same, func([]byte) ([]byte, error) { return nil, errors.New("secret detail") }},
		"recovers too little": codec{same, func(b []byte) ([]byte, error) { return b[:10], nil }},
		"panics":              codec{func([]byte) []byte { panic("secret detail") }, nil},
	} {
		err := keymgmt.CheckProtection(provider)
		if !errors.Is(err, keymgmt.ErrProtectorUnavailable) {
			t.Errorf("%s: %v, want ErrProtectorUnavailable", name, err)
		} else if strings.Contains(err.Error(), "secret detail") {
			t.Errorf("%s: the error repeats the provider: %v", name, err)
		}
	}
}

// levelCounter counts log records by level.
type levelCounter struct {
	mu     sync.Mutex
	counts map[slog.Level]int
}

func (c *levelCounter) Enabled(context.Context, slog.Level) bool { return true }
func (c *levelCounter) WithAttrs([]slog.Attr) slog.Handler       { return c }
func (c *levelCounter) WithGroup(string) slog.Handler            { return c }
func (c *levelCounter) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[r.Level]++
	return nil
}

// TestEncodingProtectionIsReportedWithoutALogger replaces the default logger,
// so it does not run in parallel with other tests.
func TestEncodingProtectionIsReportedWithoutALogger(t *testing.T) {
	counter := &levelCounter{counts: map[slog.Level]int{}}
	former := slog.Default()
	slog.SetDefault(slog.New(counter))
	defer slog.SetDefault(former)

	m := keymgmt.NewManager(keymgmt.Config{
		Enabled: true, AutoCreate: true,
		AllowedAlgorithms: []string{keymgmt.AlgES256},
	}, nil, impl.NewDataProtectionProvider(), nil, nil, nil)
	for i := 0; i < 2; i++ {
		if _, err := m.SigningCandidates(context.Background()); err != nil {
			t.Fatalf("an encoding provider must not fail the manager: %v", err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	counter.mu.Lock()
	defer counter.mu.Unlock()
	if got := counter.counts[slog.LevelError]; got != 1 {
		t.Fatalf("%d errors in the default log, want 1", got)
	}
	if len(counter.counts) != 1 {
		t.Fatalf("records by level = %v, want the error only", counter.counts)
	}
}
