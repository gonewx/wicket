// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	keyScenePrivate  = "private-7f3a"
	keySceneAudience = "https://issuer.example"
)

// countingRequestObjects counts the objects that reach the wrapped validator
// and keeps the client of the last one.
type countingRequestObjects struct {
	validators.JwtRequestValidator
	calls  int
	client *storage_models.Client
}

func (c *countingRequestObjects) Validate(ctx *validators_contexts.JwtRequestValidationContext) (*validators_models.JwtRequestValidationResult, error) {
	c.calls++
	c.client = ctx.Client
	return c.JwtRequestValidator.Validate(ctx)
}

// registeredKeysScene validates request objects of client, which may publish
// a JWK Set at an address that counts its requests.
type registeredKeysScene struct {
	t         *testing.T
	now       time.Time
	clock     *cibaTestClock
	client    *storage_models.Client
	inner     *countingRequestObjects
	validator *RegisteredKeysRequestObjectValidator
	published string
	address   string
	requests  atomic.Int64
	logs      bytes.Buffer
}

func newRegisteredKeysScene(t *testing.T, fetch bool) *registeredKeysScene {
	t.Helper()
	s := &registeredKeysScene{t: t, now: time.Now(), client: storage_models.NewClient(), published: `{"keys":[]}`}
	s.client.ClientId = "client"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		_, _ = w.Write([]byte(s.published))
	}))
	t.Cleanup(server.Close)
	s.address = server.URL
	s.clock = &cibaTestClock{now: s.now}
	logger := slog.New(slog.NewTextHandler(&s.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	inner := NewJwtRequestValidator(config_options.NewWicketOptions(), nil, logger)
	inner.SetAudienceUri(keySceneAudience)
	s.inner = &countingRequestObjects{JwtRequestValidator: inner}
	keys := clientassertion.NewKeySource(func() clientassertion.Options { return clientassertion.Options{HTTPClient: server.Client()} }, s.clock, logger)
	s.validator = NewRegisteredKeysRequestObjectValidator(s.inner, keys, s.clock, fetch)
	return s
}

func (s *registeredKeysScene) validate(object string) error {
	s.t.Helper()
	result, err := s.validator.Validate(&validators_contexts.JwtRequestValidationContext{Client: s.client, JwtTokenString: object})
	require.Equal(s.t, err == nil, result != nil)
	if err != nil {
		require.NotContains(s.t, err.Error(), keyScenePrivate)
	}
	require.NotContains(s.t, s.logs.String(), keyScenePrivate)
	return err
}

// object signs a request object with key; an empty kid leaves it out.
func (s *registeredKeysScene) object(algorithm jwa.SignatureAlgorithm, key any, kid string, further map[string]any) string {
	s.t.Helper()
	headers := jws.NewHeaders()
	if kid != "" {
		require.NoError(s.t, headers.Set(jws.KeyIDKey, kid))
	}
	signed, err := jws.Sign(s.payload(further), jws.WithKey(algorithm, key, jws.WithProtectedHeaders(headers)))
	require.NoError(s.t, err)
	return string(signed)
}

func (s *registeredKeysScene) payload(further map[string]any) []byte {
	payload := map[string]any{"iss": "client", "aud": keySceneAudience, "exp": s.now.Add(time.Minute).Unix(), "state": keyScenePrivate}
	for name, value := range further {
		payload[name] = value
	}
	raw, err := json.Marshal(payload)
	require.NoError(s.t, err)
	return raw
}

// objectWithHeader is object with a header written as given.
func (s *registeredKeysScene) objectWithHeader(header string, sign func(input []byte) []byte) string {
	input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(s.payload(nil))
	return input + "." + base64.RawURLEncoding.EncodeToString(sign([]byte(input)))
}

func (s *registeredKeysScene) jwk(key any, members map[string]any) string {
	s.t.Helper()
	imported, err := jwk.Import(key)
	require.NoError(s.t, err)
	public, err := imported.PublicKey()
	require.NoError(s.t, err)
	for name, value := range members {
		require.NoError(s.t, public.Set(name, value))
	}
	raw, err := json.Marshal(public)
	require.NoError(s.t, err)
	return string(raw)
}

func (s *registeredKeysScene) register(values ...string) {
	for _, value := range values {
		secret := storage_models.NewSecret()
		secret.Type = wicket.SecretTypesJsonWebKey
		secret.Value = value
		s.client.ClientSecrets = append(s.client.ClientSecrets, secret)
	}
}

func ellipticKeys(t *testing.T, count int) []*ecdsa.PrivateKey {
	t.Helper()
	keys := make([]*ecdsa.PrivateKey, count)
	for i := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		keys[i] = key
	}
	return keys
}

func kidMember(kid string) map[string]any { return map[string]any{"kid": kid} }

func TestVerifyingKeyIsTheOnlyOneHandedOn(t *testing.T) {
	s := newRegisteredKeysScene(t, false)
	keys := ellipticKeys(t, 3)
	s.register(s.jwk(keys[0], kidMember("k1")), s.jwk(keys[1], kidMember("k1")), s.jwk(keys[2], nil))
	registered := s.client.ClientSecrets
	require.NoError(t, s.validate(s.object(jwa.ES256(), keys[1], "k1", nil)))
	require.Len(t, s.inner.client.ClientSecrets, 1)
	require.Contains(t, s.inner.client.ClientSecrets[0].Value, `"kid":"k1"`)
	require.Len(t, s.client.ClientSecrets, 3, "the client of the caller was changed")
	require.Equal(t, registered, s.client.ClientSecrets)
	require.NotContains(t, registered[2].Value, "kid")
}

// TestAtMostTenKeysAreTried counts over every place keys are registered.
func TestAtMostTenKeysAreTried(t *testing.T) {
	keys := ellipticKeys(t, 11)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	registerSame := func(s *registeredKeysScene, count int) {
		for _, key := range keys[:count] {
			s.register(s.jwk(key, kidMember("k1")))
		}
	}
	t.Run("tenth", func(t *testing.T) {
		s := newRegisteredKeysScene(t, false)
		registerSame(s, 10)
		require.NoError(t, s.validate(s.object(jwa.ES256(), keys[9], "k1", nil)))
	})
	t.Run("eleventh", func(t *testing.T) {
		s := newRegisteredKeysScene(t, false)
		registerSame(s, 11)
		require.Error(t, s.validate(s.object(jwa.ES256(), keys[10], "k1", nil)))
		require.Zero(t, s.inner.calls)
	})
	t.Run("keys of another kind do not count", func(t *testing.T) {
		s := newRegisteredKeysScene(t, false)
		registerSame(s, 11)
		s.register(s.jwk(rsaKey, kidMember("k1")))
		require.NoError(t, s.validate(s.object(jwa.RS256(), rsaKey, "k1", nil)))
	})
	t.Run("ten in secrets, one in Jwks", func(t *testing.T) {
		s := newRegisteredKeysScene(t, false)
		registerSame(s, 10)
		s.client.Jwks = `{"keys":[` + s.jwk(keys[10], kidMember("k1")) + `]}`
		require.Error(t, s.validate(s.object(jwa.ES256(), keys[10], "k1", nil)))
	})
	for count, fetches := range map[int]int64{9: 1, 10: 0} {
		t.Run(fmt.Sprintf("%d in secrets, one at the JwksUri", count), func(t *testing.T) {
			s := newRegisteredKeysScene(t, true)
			registerSame(s, count)
			s.client.JwksUri = s.address
			s.published = `{"keys":[` + s.jwk(keys[10], kidMember("k1")) + `]}`
			require.Equal(t, count == 9, s.validate(s.object(jwa.ES256(), keys[10], "k1", nil)) == nil)
			require.Equal(t, fetches, s.requests.Load())
		})
	}
}

// TestJwksComesBeforeSecretsWithoutAKeyId spends all attempts on secrets that
// name no key id unless the JWK Set is tried first.
func TestJwksComesBeforeSecretsWithoutAKeyId(t *testing.T) {
	keys := ellipticKeys(t, 11)
	s := newRegisteredKeysScene(t, false)
	for _, key := range keys[:10] {
		s.register(s.jwk(key, nil))
	}
	s.client.Jwks = `{"keys":[` + s.jwk(keys[10], kidMember("k1")) + `]}`
	require.NoError(t, s.validate(s.object(jwa.ES256(), keys[10], "k1", nil)))
}

// TestSecretsWithoutAKeyIdComeBeforeTheJwksUri needs no fetch for a key that is
// at hand.
func TestSecretsWithoutAKeyIdComeBeforeTheJwksUri(t *testing.T) {
	key := ellipticKeys(t, 1)[0]
	s := newRegisteredKeysScene(t, true)
	s.register(s.jwk(key, nil))
	s.client.JwksUri = s.address
	s.published = `{"keys":[` + s.jwk(key, kidMember("k1")) + `]}`
	require.NoError(t, s.validate(s.object(jwa.ES256(), key, "k1", nil)))
	require.Zero(t, s.requests.Load())
}

// TestTheVerdictAfterTheSignatureIsFinal sends objects a key verifies and the
// wrapped validator refuses.
func TestTheVerdictAfterTheSignatureIsFinal(t *testing.T) {
	key := ellipticKeys(t, 1)[0]
	for name, further := range map[string]map[string]any{
		"expired":        {"exp": time.Now().Add(-time.Hour).Unix()},
		"other audience": {"aud": "https://other.example"},
		"other issuer":   {"iss": "someone"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newRegisteredKeysScene(t, true)
			s.register(s.jwk(key, kidMember("k1")), s.jwk(key, nil))
			s.client.JwksUri = s.address
			s.published = `{"keys":[` + s.jwk(key, kidMember("k1")) + `]}`
			require.Error(t, s.validate(s.object(jwa.ES256(), key, "k1", further)))
			require.Equal(t, 1, s.inner.calls)
			require.Zero(t, s.requests.Load())
		})
	}
}

// TestRequestsThatCauseNoFetch sends objects no key of a JWK Set can verify,
// or only repeats one that failed.
func TestRequestsThatCauseNoFetch(t *testing.T) {
	keys := ellipticKeys(t, 2)
	for name, object := range map[string]func(s *registeredKeysScene) string{
		"symmetric": func(s *registeredKeysScene) string {
			return s.object(jwa.HS256(), bytes.Repeat([]byte{7}, 32), "k1", nil)
		},
		"not signed": func(s *registeredKeysScene) string {
			return s.objectWithHeader(`{"alg":"none"}`, func([]byte) []byte { return nil })
		},
		"unknown alg": func(s *registeredKeysScene) string {
			return s.objectWithHeader(`{"alg":"XY256"}`, func([]byte) []byte { return []byte("x") })
		},
		"not an object":  func(*registeredKeysScene) string { return keyScenePrivate },
		"three segments": func(*registeredKeysScene) string { return "a." + keyScenePrivate + ".c" },
	} {
		t.Run(name, func(t *testing.T) {
			s := newRegisteredKeysScene(t, true)
			s.client.JwksUri = s.address
			require.Error(t, s.validate(object(s)))
			require.Zero(t, s.requests.Load())
			require.Zero(t, s.inner.calls)
		})
	}
	t.Run("repeated", func(t *testing.T) {
		s := newRegisteredKeysScene(t, true)
		s.client.JwksUri = s.address
		s.published = `{"keys":[` + s.jwk(keys[0], kidMember("k1")) + `]}`
		for i := range 20 {
			require.Error(t, s.validate(s.object(jwa.ES256(), keys[1], fmt.Sprintf("unknown-%d", i), nil)))
		}
		require.Equal(t, int64(1), s.requests.Load())
	})
}

// TestKeyAndAlgorithmHaveToFit signs with registered key material under an
// algorithm for another type of key.
func TestKeyAndAlgorithmHaveToFit(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	symmetric := bytes.Repeat([]byte{7}, 32)
	hmacWith := func(key []byte) func([]byte) []byte {
		return func(input []byte) []byte {
			mac := hmac.New(sha256.New, key)
			mac.Write(input)
			return mac.Sum(nil)
		}
	}
	for _, algorithm := range []string{"RS256", "PS256", "ES256"} {
		for name, members := range map[string]map[string]any{"plain": kidMember("k1"), "for HS256": {"kid": "k1", "alg": "HS256"}} {
			t.Run("symmetric key under "+algorithm+", "+name, func(t *testing.T) {
				s := newRegisteredKeysScene(t, false)
				s.register(s.jwk(symmetric, members))
				require.Error(t, s.validate(s.objectWithHeader(`{"alg":"`+algorithm+`","kid":"k1"}`, hmacWith(symmetric))))
				require.Zero(t, s.inner.calls)
			})
		}
	}
	t.Run("RSA key under HS256", func(t *testing.T) {
		s := newRegisteredKeysScene(t, false)
		registered := s.jwk(rsaKey, kidMember("k1"))
		s.register(registered)
		for _, material := range [][]byte{rsaKey.N.Bytes(), []byte(registered)} {
			require.Error(t, s.validate(s.objectWithHeader(`{"alg":"HS256","kid":"k1"}`, hmacWith(material))))
		}
		require.Zero(t, s.inner.calls)
	})
	t.Run("header", func(t *testing.T) {
		s := newRegisteredKeysScene(t, false)
		s.register(s.jwk(symmetric, kidMember("k1")))
		for header, accepted := range map[string]bool{
			`{"alg":"HS256","kid":"k1"}`:               true,
			`{"alg":"HS256","alg":"HS256","kid":"k1"}`: false,
			`{"alg":"RS256","alg":"HS256","kid":"k1"}`: false,
			`{"ALG":"HS256","kid":"k1"}`:               false,
			`{"alg":"HS256","Alg":"RS256","kid":"k1"}`: false,
			`{"alg":"hs256","kid":"k1"}`:               false,
			`{"kid":"k1"}`:                             false,
		} {
			require.Equal(t, accepted, s.validate(s.objectWithHeader(header, hmacWith(symmetric))) == nil, header)
		}
	})
}

// TestKeyForEncryptionDoesNotHideItsTwin registers one key twice, first for
// encryption.
func TestKeyForEncryptionDoesNotHideItsTwin(t *testing.T) {
	key := ellipticKeys(t, 1)[0]
	s := newRegisteredKeysScene(t, false)
	s.register(s.jwk(key, map[string]any{"kid": "k1", "use": "enc"}))
	object := s.object(jwa.ES256(), key, "k1", nil)
	require.Error(t, s.validate(object))
	s.register(s.jwk(key, map[string]any{"kid": "k1", "use": "sig"}))
	require.NoError(t, s.validate(object))
}

func TestExpirationOfARegisteredKey(t *testing.T) {
	key := ellipticKeys(t, 1)[0]
	for name, test := range map[string]struct {
		after    time.Duration
		accepted bool
	}{"a nanosecond ago": {-1, false}, "now": {0, false}, "in a nanosecond": {1, true}} {
		t.Run(name, func(t *testing.T) {
			s := newRegisteredKeysScene(t, false)
			s.register(s.jwk(key, kidMember("k1")))
			s.client.ClientSecrets[0].Expiration = s.now.Add(test.after)
			require.Equal(t, test.accepted, s.validate(s.object(jwa.ES256(), key, "k1", nil)) == nil)
		})
	}
}

func TestRecordsThatCannotBeReadAreSkipped(t *testing.T) {
	key := ellipticKeys(t, 1)[0]
	s := newRegisteredKeysScene(t, false)
	s.register("", "not json", "null", "[]", `{"keys":null}`, `{"keys":[]}`, `{"kty":"XY","kid":"k1"}`, `{"kty":"EC","kid":"k1"}`,
		`{"keys":[null,1,{"kty":"XY","kid":"k1"},`+s.jwk(key, kidMember("k1"))+`]}`)
	for _, value := range []string{"", "%", base64.StdEncoding.EncodeToString([]byte("not a certificate"))} {
		secret := storage_models.NewSecret()
		secret.Type = wicket.SecretTypesX509CertificateBase64
		secret.Value = value
		s.client.ClientSecrets = append([]*storage_models.Secret{nil, secret}, s.client.ClientSecrets...)
	}
	require.NoError(t, s.validate(s.object(jwa.ES256(), key, "k1", nil)))
}

// TestCertificateSecretHoldingAJwk covers the encoding Client.GetKeys reads.
func TestCertificateSecretHoldingAJwk(t *testing.T) {
	key := ellipticKeys(t, 1)[0]
	s := newRegisteredKeysScene(t, false)
	secret := storage_models.NewSecret()
	secret.Type = wicket.SecretTypesX509CertificateBase64
	secret.Value = base64.StdEncoding.EncodeToString([]byte(s.jwk(key, kidMember("k1"))))
	s.client.ClientSecrets = []*storage_models.Secret{secret}
	require.NoError(t, s.validate(s.object(jwa.ES256(), key, "k1", nil)))
	require.Error(t, s.validate(s.object(jwa.ES256(), key, "k2", nil)))
}

func TestMissingObjectOrClient(t *testing.T) {
	s := newRegisteredKeysScene(t, true)
	for _, ctx := range []*validators_contexts.JwtRequestValidationContext{
		{Client: s.client}, {Client: s.client, JwtTokenString: " "}, {JwtTokenString: "a.b.c"},
	} {
		result, err := s.validator.Validate(ctx)
		require.Error(t, err)
		require.Nil(t, result)
	}
}
