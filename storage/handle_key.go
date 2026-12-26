// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// HandleKeyPrefix starts every key a handle is hashed to.
const HandleKeyPrefix = "wicketh1_"

// handleKeyLength is the length of every hashed key: the prefix and the
// unpadded base64url encoding of 32 bytes.
const handleKeyLength = len(HandleKeyPrefix) + 43

// HandleKind is what a handle stands for. The same string has a different key
// as a handle of another kind.
type HandleKind string

const (
	HandleKindAuthorizationCode HandleKind = "authorization_code"
	HandleKindRefreshToken      HandleKind = "refresh_token"
	HandleKindReferenceToken    HandleKind = "reference_token"
	HandleKindDeviceCode        HandleKind = "device_code"
	HandleKindUserCode          HandleKind = "user_code"
)

// HandleStorage decides which keys authorization codes, refresh tokens,
// reference tokens, device codes and user codes are stored under and found by.
type HandleStorage int

const (
	// HandleStorageHashed stores new records under the hash of their handle
	// and finds records under the hash and under the handle itself. No
	// instance of a version that does not hash handles may run next to it.
	HandleStorageHashed HandleStorage = iota
	// HandleStorageRaw stores new records under the handle itself and finds
	// both. It is the first step of a rolling update, while instances of a
	// version that does not hash handles are still running.
	HandleStorageRaw
	// HandleStorageHashedOnly stores and finds records under the hash only. It
	// is for new deployments, and for stores that hold no unhashed handle any
	// more.
	HandleStorageHashedOnly
)

// Valid reports whether s is a declared value.
func (s HandleStorage) Valid() bool {
	return s >= HandleStorageHashed && s <= HandleStorageHashedOnly
}

// HandleKey returns the key a handle is stored under once it is hashed:
// HandleKeyPrefix and the unpadded base64url encoding of a SHA-256 digest, 52
// characters from [A-Za-z0-9_-]. Hosts use it to find the record of a handle
// in their own store. Do not write a key to a log: a version that does not
// hash handles accepts it as a handle.
//
// A user code is stored under another key while the host has set a data
// protection key; look it up through the device flow store of the container.
func HandleKey(kind HandleKind, handle string) string {
	digest := sha256.Sum256([]byte(handleKeyInput(kind, handle)))
	return encodeHandleKey(digest[:])
}

// KeyedHandleKey is HandleKey with HMAC-SHA256 under key in place of the plain
// digest, so that the handle cannot be found by trying every value.
func KeyedHandleKey(key []byte, kind HandleKind, handle string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(handleKeyInput(kind, handle)))
	return encodeHandleKey(mac.Sum(nil))
}

// IsHandleKey reports whether key has the form HandleKey and KeyedHandleKey
// return.
func IsHandleKey(key string) bool {
	encoded, ok := strings.CutPrefix(key, HandleKeyPrefix)
	if !ok || len(key) != handleKeyLength {
		return false
	}
	digest, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(digest) == sha256.Size
}

func handleKeyInput(kind HandleKind, handle string) string {
	return "wicket.handle.v1:" + string(kind) + ":" + handle
}

func encodeHandleKey(digest []byte) string {
	return HandleKeyPrefix + base64.RawURLEncoding.EncodeToString(digest)
}
