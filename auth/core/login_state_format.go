// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/utils"
)

// loginKeyParameter is the parameter of the properties that holds the key of
// the login. Parameters are never serialized.
const loginKeyParameter = ".login_key"

// loginKeyLength is the length of a login key in bytes.
const loginKeyLength = 32

// loginKey is the key of one login. It holds the key in a function, because
// fmt prints the fields of a struct for some verbs even when they are not
// exported and the struct has a Format method.
type loginKey struct{ bytes func() []byte }

func holdLoginKey(key []byte) *loginKey { return &loginKey{func() []byte { return key }} }

// newLoginKey makes the key of the login that properties start and returns
// the value of its correlation cookie.
func newLoginKey(properties *auth.Properties) (string, error) {
	key, err := utils.CreateRandomKey(loginKeyLength)
	if err != nil {
		return "", err
	}
	properties.SetParameter(loginKeyParameter, holdLoginKey(key))
	return base64.RawURLEncoding.EncodeToString(key), nil
}

// errLoginNotStarted reports properties that no login was started with.
var errLoginNotStarted = errors.New("the state can only be protected after GenerateCorrelationId has started the login")

// LoginStateFormat is the default format of the state of a remote login. It
// encrypts the state with a key of that login, which only the correlation
// cookie holds, and binds it to the login and to the scheme. What it encrypts
// has been protected by data protection before.
//
// Protect needs properties that GenerateCorrelationId has started a login
// with. Unprotect always returns nil, because the key is in a cookie of the
// request: read the state with RemoteHandler.ReadState.
type LoginStateFormat struct {
	scheme string
	inner  SecureDataFormat[auth.Properties]
}

var _ SecureDataFormat[auth.Properties] = (*LoginStateFormat)(nil)

// NewLoginStateFormat returns the state format of the authentication scheme.
func NewLoginStateFormat(scheme string, protector dp.DataProtector) *LoginStateFormat {
	return &LoginStateFormat{scheme: scheme, inner: NewPropertiesDataFormat(protector)}
}

// Protect returns the correlation id, a dot and the encrypted properties.
func (f *LoginStateFormat) Protect(properties *auth.Properties) (string, error) {
	return f.ProtectWithPurpose(properties, "")
}

// ProtectWithPurpose is Protect with a purpose for data protection.
// RemoteHandler.ReadState reads only states without one.
func (f *LoginStateFormat) ProtectWithPurpose(properties *auth.Properties, purpose string) (string, error) {
	if properties == nil {
		return "", errLoginNotStarted
	}
	key, ok := properties.GetParameter(loginKeyParameter).(*loginKey)
	id := properties.Items[CorrelationProperty]
	if _, dated := loginStart(id); !ok || !dated {
		return "", errLoginNotStarted
	}
	text, err := f.inner.ProtectWithPurpose(properties, purpose)
	if err != nil {
		return "", err
	}
	aead, err := key.aead()
	if err != nil {
		return "", err
	}
	nonce, err := utils.CreateRandomKey(aead.NonceSize())
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(text), f.boundTo(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Unprotect returns nil, see LoginStateFormat.
func (f *LoginStateFormat) Unprotect(string) *auth.Properties { return nil }

// UnprotectWithPurpose returns nil, see LoginStateFormat.
func (f *LoginStateFormat) UnprotectWithPurpose(string, string) *auth.Properties { return nil }

// open decrypts the state of the login id with the value of its cookie.
func (f *LoginStateFormat) open(id, sealed, cookieValue string) *auth.Properties {
	if !isRandomKey(cookieValue) {
		return nil
	}
	encoding := base64.RawURLEncoding.Strict()
	key, err := encoding.DecodeString(cookieValue)
	if err != nil {
		return nil
	}
	data, err := encoding.DecodeString(sealed)
	if err != nil {
		return nil
	}
	aead, err := holdLoginKey(key).aead()
	if err != nil || len(data) < aead.NonceSize() {
		return nil
	}
	text, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], f.boundTo(id))
	if err != nil {
		return nil
	}
	properties := f.inner.Unprotect(string(text))
	if properties == nil || properties.Items[CorrelationProperty] != id {
		return nil
	}
	return properties
}

// boundTo is the additional data of the encryption. The length of id is
// fixed, so no two logins and schemes share it.
func (f *LoginStateFormat) boundTo(id string) []byte { return []byte(id + "." + f.scheme) }

func (k *loginKey) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.bytes())
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ReadState reads the state a remote login comes back with. A LoginStateFormat
// gets its key from the correlation cookie of the request; any other format is
// used as it is.
//
// ReadState returns nil when the state cannot be read. It is also nil when the
// correlation id in front of it does not have the form GenerateCorrelationId
// gives it, and when the correlation cookie is missing while the login may
// still be under way.
//
// When the cookie is missing because the time limit of the login has passed,
// ReadState returns new properties that hold the correlation id and nothing
// else: no deadline and nothing of the state. They only make
// ValidateCorrelationId report ErrRemoteLoginExpired.
//
// A result that is not nil therefore does not mean that the state is valid.
// The caller must call ValidateCorrelationId next and must not use anything
// the properties hold before that has succeeded.
func (h *RemoteHandler[T]) ReadState(format SecureDataFormat[auth.Properties], state string) *auth.Properties {
	encrypted, ok := format.(*LoginStateFormat)
	if !ok {
		return format.Unprotect(state)
	}
	id, sealed, _ := strings.Cut(state, ".")
	// The id comes from the address: check it before it names a cookie.
	start, ok := loginStart(id)
	if !ok {
		return nil
	}
	cookie, err := h.Request().Cookie(h.Options.CorrelationCookie().Name() + id)
	if errors.Is(err, http.ErrNoCookie) {
		over := time.UnixMilli(start).Add(h.loginTimeLimit())
		if !h.Clock.Now().After(over) {
			return nil
		}
		properties := auth.NewProperties()
		properties.SetString(CorrelationProperty, &id)
		return properties
	}
	if err != nil {
		return nil
	}
	return encrypted.open(id, sealed, cookie.Value)
}
