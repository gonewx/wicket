// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storage

import (
	"encoding/hex"
	"regexp"
	"testing"
)

func TestHandleKeyFormat(t *testing.T) {
	t.Parallel()

	const handle = "4F2C9A7B1D3E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8"
	key, err := hex.DecodeString("d4ef14f59f31300bfec8e78f43813cadf64252d7bfdcdcb968bd5d7cd76aef46")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct{ got, want string }{
		"authorization code": {HandleKey(HandleKindAuthorizationCode, handle), "wicketh1_42wegYxKlLF3PQQ9AnAu2vwAlvBBbqx2rh7PnParbBQ"},
		"refresh token":      {HandleKey(HandleKindRefreshToken, handle), "wicketh1_-di_guSz86A9EuzvBmJvRcnf-dlOxSOeZQSVuPWRS_U"},
		"reference token":    {HandleKey(HandleKindReferenceToken, handle), "wicketh1_jDcEDiGWLuee88ai6S-9D2lPGBzZFUdlK811HFa2Xh4"},
		"device code":        {HandleKey(HandleKindDeviceCode, handle), "wicketh1_7I6BrTIvqepqzh_TxgO-6cD1tMU54P7W-Gd5rwMyBBE"},
		"user code":          {HandleKey(HandleKindUserCode, "123456789"), "wicketh1_L1xjoT0rqU3p5WADnyD1cjOMwsAIJpgvcGysT3W7N0o"},
		"keyed user code":    {KeyedHandleKey(key, HandleKindUserCode, "123456789"), "wicketh1_J1UsKi5hLfqy7fKT-an_-2xfC5_km8ca9YvIuelH_ko"},
	}
	form := regexp.MustCompile("^wicketh1_[A-Za-z0-9_-]{43}$")
	seen := map[string]string{}
	for name, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: key %q, want %q", name, tc.got, tc.want)
		}
		if len(tc.got) != 52 || !form.MatchString(tc.got) || !IsHandleKey(tc.got) {
			t.Errorf("%s: %q does not have the form of a key", name, tc.got)
		}
		if other, ok := seen[tc.got]; ok {
			t.Errorf("%s and %s share a key", name, other)
		}
		seen[tc.got] = name
	}
}

func TestIsHandleKeyRefusesOtherStrings(t *testing.T) {
	t.Parallel()

	key := HandleKey(HandleKindRefreshToken, "handle")
	for _, other := range []string{"", "handle", HandleKeyPrefix, key[1:], key + "A", key[:len(key)-1], key[:51] + "=", key[:51] + "+", key[:51] + "\n", " " + key[:51]} {
		if IsHandleKey(other) {
			t.Errorf("IsHandleKey(%q) = true", other)
		}
	}
}

func TestHandleStorageValid(t *testing.T) {
	t.Parallel()

	var zero HandleStorage
	if zero != HandleStorageHashed {
		t.Error("the zero value does not hash handles")
	}
	for value, want := range map[HandleStorage]bool{
		HandleStorageHashed: true, HandleStorageRaw: true, HandleStorageHashedOnly: true, -1: false, 3: false,
	} {
		if value.Valid() != want {
			t.Errorf("HandleStorage(%d).Valid() = %v", int(value), !want)
		}
	}
}
