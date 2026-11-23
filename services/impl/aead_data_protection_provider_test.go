// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/gonewx/wicket/dp"
)

func testDataProtectionKey(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, DataProtectionKeyMinLength)
}

func newTestAEADProvider(t *testing.T, key []byte) *AEADDataProtectionProvider {
	t.Helper()
	provider, err := NewAEADDataProtectionProvider(key)
	if err != nil {
		t.Fatalf("NewAEADDataProtectionProvider: %v", err)
	}
	return provider
}

func TestAEADDataProtectionRoundTrip(t *testing.T) {
	provider := newTestAEADProvider(t, testDataProtectionKey(1))
	for name, plain := range map[string][]byte{
		"empty":  {},
		"short":  []byte("x"),
		"binary": {0, 1, 2, 0xff, 0xfe},
		"long":   bytes.Repeat([]byte("payload"), 1000),
	} {
		t.Run(name, func(t *testing.T) {
			protector := provider.Create("purpose").Create("sub")
			sealed := protector.Protect(plain)
			if _, err := base64.RawURLEncoding.Strict().DecodeString(string(sealed)); err != nil {
				t.Fatalf("protected form is not unpadded base64url: %v", err)
			}
			got, err := protector.Unprotect(sealed)
			if err != nil {
				t.Fatalf("Unprotect: %v", err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatalf("Unprotect = %q, want %q", got, plain)
			}
			if got == nil {
				t.Fatal("Unprotect returned nil for a valid payload")
			}
		})
	}
}

func TestAEADDataProtectionSameKeyInteroperates(t *testing.T) {
	sealed := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a").Protect([]byte("hello"))
	got, err := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a").Unprotect(sealed)
	if err != nil || string(got) != "hello" {
		t.Fatalf("another provider with the same key: %q, %v", got, err)
	}
}

func TestAEADDataProtectionUsesRandomNonces(t *testing.T) {
	protector := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a")
	first := protector.Protect([]byte("same"))
	second := protector.Protect([]byte("same"))
	if bytes.Equal(first, second) {
		t.Fatal("two protections of the same payload are equal")
	}
}

func TestAEADDataProtectionRejectsTampering(t *testing.T) {
	protector := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a")
	sealed := protector.Protect([]byte("tamper with me"))
	payload, err := base64.RawURLEncoding.DecodeString(string(sealed))
	if err != nil {
		t.Fatal(err)
	}
	encode := func(b []byte) []byte { return []byte(base64.RawURLEncoding.EncodeToString(b)) }

	// Every byte of the decoded payload: version, nonce, ciphertext and tag.
	for i := range payload {
		tampered := append([]byte(nil), payload...)
		tampered[i] ^= 0x01
		if _, err := protector.Unprotect(encode(tampered)); err == nil {
			t.Fatalf("payload with byte %d flipped was accepted", i)
		}
	}
	// Every character of the encoded text, including the trailing one whose
	// low bits are padding.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := range sealed {
		for _, c := range []byte(alphabet) {
			if c == sealed[i] {
				continue
			}
			tampered := append([]byte(nil), sealed...)
			tampered[i] = c
			if _, err := protector.Unprotect(tampered); err == nil {
				t.Fatalf("protected text with character %d replaced by %q was accepted", i, c)
			}
		}
	}
	// Inserted line breaks, which the base64 decoder would skip.
	for _, br := range []string{"\n", "\r", "\r\n"} {
		for _, at := range []int{0, 5, len(sealed)} {
			tampered := append(append(append([]byte(nil), sealed[:at]...), br...), sealed[at:]...)
			if _, err := protector.Unprotect(tampered); err == nil {
				t.Fatalf("protected text with %q inserted at %d was accepted", br, at)
			}
		}
	}
	// Truncations.
	for n := 0; n < len(payload); n++ {
		if _, err := protector.Unprotect(encode(payload[:n])); err == nil {
			t.Fatalf("payload truncated to %d bytes was accepted", n)
		}
	}
	for n := 0; n < len(sealed); n++ {
		if _, err := protector.Unprotect(sealed[:n]); err == nil {
			t.Fatalf("protected text truncated to %d characters was accepted", n)
		}
	}
	// Unknown versions.
	for _, version := range []byte{0x00, 0x02, 0xff} {
		tampered := append([]byte(nil), payload...)
		tampered[0] = version
		if _, err := protector.Unprotect(encode(tampered)); err == nil {
			t.Fatalf("payload with version %#x was accepted", version)
		}
	}
	// Appended data.
	if _, err := protector.Unprotect(encode(append(append([]byte(nil), payload...), 0))); err == nil {
		t.Fatal("payload with an appended byte was accepted")
	}
}

func TestAEADDataProtectionRejectsPlainEncodings(t *testing.T) {
	protector := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a")
	plain := []byte(`{"Data":{"SessionId":"sid","ClientIds":["rp1"]},"Created":1}`)
	for name, forged := range map[string][]byte{
		"base64url":        []byte(base64.RawURLEncoding.EncodeToString(plain)),
		"padded base64url": []byte(base64.URLEncoding.EncodeToString(plain)),
		"default encoder":  NewDataProtectionProvider().Create("a").Protect(plain),
		"raw":              plain,
		"empty":            {},
	} {
		if _, err := protector.Unprotect(forged); err == nil {
			t.Fatalf("%s forgery was accepted", name)
		}
	}
}

func TestAEADDataProtectionRejectsAnotherKey(t *testing.T) {
	sealed := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a").Protect([]byte("secret"))
	if _, err := newTestAEADProvider(t, testDataProtectionKey(2)).Create("a").Unprotect(sealed); err == nil {
		t.Fatal("payload of another key was accepted")
	}
}

func TestAEADDataProtectionSeparatesPurposeChains(t *testing.T) {
	provider := newTestAEADProvider(t, testDataProtectionKey(1))
	chains := map[string]dp.DataProtector{
		`Create("a.b")`:              provider.Create("a.b"),
		`Create("a").Create("b")`:    provider.Create("a").Create("b"),
		`Create("b")`:                provider.Create("b"),
		`Create("a")`:                provider.Create("a"),
		`Create("ab")`:               provider.Create("ab"),
		`Create("a").Create("")`:     provider.Create("a").Create(""),
		`Create("").Create("a")`:     provider.Create("").Create("a"),
		`Create("a\x00").Create("")`: provider.Create("a\x00").Create(""),
	}
	for sealerName, sealer := range chains {
		sealed := sealer.Protect([]byte("payload"))
		for openerName, opener := range chains {
			_, err := opener.Unprotect(sealed)
			if sealerName == openerName && err != nil {
				t.Fatalf("%s cannot open its own payload: %v", sealerName, err)
			}
			if sealerName != openerName && err == nil {
				t.Fatalf("%s opened a payload of %s", openerName, sealerName)
			}
		}
	}
	// Extending a chain does not change the protector it was created from.
	parent := provider.Create("a")
	_ = parent.Create("b")
	if _, err := parent.Unprotect(provider.Create("a").Protect([]byte("x"))); err != nil {
		t.Fatalf("parent protector changed after Create: %v", err)
	}
}

func TestAEADDataProtectionInfoEncoding(t *testing.T) {
	got := aeadDataProtectionInfoFor([]string{"ab", ""})
	want := append([]byte("wicket.dataprotection.v1"), 0, 0, 0, 2, 'a', 'b', 0, 0, 0, 0)
	if !bytes.Equal(got, want) {
		t.Fatalf("info = %q, want %q", got, want)
	}
}

func TestAEADDataProtectionRejectsShortKeys(t *testing.T) {
	for _, n := range []int{0, 1, 16, DataProtectionKeyMinLength - 1} {
		provider, err := NewAEADDataProtectionProvider(make([]byte, n))
		if err == nil || provider != nil {
			t.Fatalf("key of %d bytes was accepted", n)
		}
		if !strings.Contains(err.Error(), "32") {
			t.Fatalf("error %q does not name the minimum length", err)
		}
	}
	if _, err := NewAEADDataProtectionProvider(make([]byte, DataProtectionKeyMinLength+32)); err != nil {
		t.Fatalf("longer key rejected: %v", err)
	}
}

func TestAEADDataProtectionCopiesTheKey(t *testing.T) {
	key := testDataProtectionKey(1)
	provider := newTestAEADProvider(t, key)
	sealed := provider.Create("a").Protect([]byte("payload"))
	for i := range key {
		key[i] = 9
	}
	if _, err := provider.Create("a").Unprotect(sealed); err != nil {
		t.Fatalf("changing the caller's key slice changed the provider: %v", err)
	}
	if _, err := newTestAEADProvider(t, testDataProtectionKey(1)).Create("a").Unprotect(provider.Create("a").Protect([]byte("x"))); err != nil {
		t.Fatalf("provider no longer uses the original key: %v", err)
	}
}
