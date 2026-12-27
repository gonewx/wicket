// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package requestobjectkeys

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"

	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestRequestObjectsWithoutAKeyId(t *testing.T) {
	keys := signingKeys()
	first, second := keys.rsa[0], keys.rsa[1]
	rs256 := jwa.RS256()
	jwk := func(key any, members map[string]any) string { return publicJwk(t, key, members) }
	elliptic := func(count int) (list []*storage_models.Secret) {
		for i := range count {
			list = append(list, jwkSecret(jwk(keys.ec[i], withKid(fmt.Sprintf("k%d", i)))))
		}
		return list
	}
	one := []*storage_models.Secret{jwkSecret(jwk(first, withKid("k1")))}

	check(t, []registration{
		{name: "RSA", secrets: one, algorithm: rs256, key: first, accepted: true},
		{name: "symmetric", secrets: []*storage_models.Secret{jwkSecret(jwk(keys.symmetric, withKid("k1")))}, algorithm: jwa.HS256(), key: keys.symmetric, accepted: true},
		{name: "EdDSA", secrets: []*storage_models.Secret{jwkSecret(jwk(keys.ed, withKid("k1")))}, algorithm: jwa.EdDSA(), key: keys.ed, accepted: true},
		{name: "registered without a key id", secrets: []*storage_models.Secret{jwkSecret(jwk(first, nil))}, algorithm: rs256, key: first, accepted: true},
		{name: "second of two", secrets: []*storage_models.Secret{one[0], jwkSecret(jwk(second, withKid("k2")))}, algorithm: rs256, key: second, accepted: true},
		{name: "certificate", secrets: []*storage_models.Secret{certificateSecret(t, first)}, algorithm: rs256, key: first, accepted: true},
		{name: "Jwks", jwks: keySet(jwk(first, withKid("k1"))), algorithm: rs256, key: first, accepted: true},
		{name: "Jwks with two keys", jwks: keySet(jwk(first, withKid("k1")), jwk(second, withKid("k2"))), algorithm: rs256, key: second, accepted: true},
		{name: "old certificate, new key in Jwks", secrets: []*storage_models.Secret{certificateSecret(t, first)}, jwks: keySet(jwk(second, withKid("k2"))),
			algorithm: rs256, key: second, accepted: true},
		{name: "JwksUri", published: keySet(jwk(first, withKid("k1"))), algorithm: rs256, key: first, accepted: true, fetches: 1},
		{name: "JwksUri without private_key_jwt", published: keySet(jwk(first, withKid("k1"))), withoutAssertions: true, algorithm: rs256, key: first},
		{name: "another key", secrets: one, algorithm: rs256, key: second},
		{name: "tenth", secrets: elliptic(10), algorithm: jwa.ES256(), key: keys.ec[9], accepted: true},
		{name: "eleventh", secrets: elliptic(11), algorithm: jwa.ES256(), key: keys.ec[10]},
		{name: "eleventh at the JwksUri", secrets: elliptic(10), published: keySet(jwk(keys.ec[10], nil)), algorithm: jwa.ES256(), key: keys.ec[10]},
	})
}

func TestRequestObjectsThatNameAKeyId(t *testing.T) {
	keys := signingKeys()
	first, second := keys.rsa[0], keys.rsa[1]
	rs256, hs256, eddsa := jwa.RS256(), jwa.HS256(), jwa.EdDSA()
	secrets := func(values ...string) (list []*storage_models.Secret) {
		for _, value := range values {
			list = append(list, jwkSecret(value))
		}
		return list
	}
	jwk := func(key any, members map[string]any) string { return publicJwk(t, key, members) }
	expiring := func(at time.Time) *storage_models.Secret {
		secret := jwkSecret(jwk(first, withKid("k1")))
		secret.Expiration = at
		return secret
	}

	check(t, []registration{
		{name: "RSA", secrets: secrets(jwk(first, withKid("k1"))), algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "symmetric", secrets: secrets(jwk(keys.symmetric, withKid("k1"))), algorithm: hs256, key: keys.symmetric, kid: "k1", accepted: true},
		{name: "EdDSA", secrets: secrets(jwk(keys.ed, withKid("k1"))), algorithm: eddsa, key: keys.ed, kid: "k1", accepted: true},
		{name: "RSA, other key id", secrets: secrets(jwk(first, withKid("k2"))), algorithm: rs256, key: first, kid: "k1"},
		{name: "symmetric, other key id", secrets: secrets(jwk(keys.symmetric, withKid("k2"))), algorithm: hs256, key: keys.symmetric, kid: "k1"},
		{name: "EdDSA, other key id", secrets: secrets(jwk(keys.ed, withKid("k2"))), algorithm: eddsa, key: keys.ed, kid: "k1"},
		{name: "registered without a key id", secrets: secrets(jwk(first, nil)), algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "second of one key id", secrets: secrets(jwk(first, withKid("k1")), jwk(second, withKid("k1"))),
			algorithm: rs256, key: second, kid: "k1", accepted: true},
		{name: "JWK Set in a secret", secrets: secrets(keySet(jwk(first, withKid("k1")), jwk(second, withKid("k2")))),
			algorithm: rs256, key: second, kid: "k2", accepted: true},
		{name: "certificate", secrets: []*storage_models.Secret{certificateSecret(t, first)}, algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "Jwks", jwks: keySet(jwk(first, withKid("k1"))), algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "Jwks with two keys", jwks: keySet(jwk(first, withKid("k1")), jwk(second, withKid("k2"))),
			algorithm: rs256, key: second, kid: "k2", accepted: true},
		{name: "Jwks, other key id", jwks: keySet(jwk(first, withKid("k2"))), algorithm: rs256, key: first, kid: "k1"},
		{name: "old certificate, new key in Jwks", secrets: []*storage_models.Secret{certificateSecret(t, first)},
			jwks: keySet(jwk(second, withKid("k2"))), algorithm: rs256, key: second, kid: "k2", accepted: true},
		{name: "JwksUri", published: keySet(jwk(first, withKid("k1"))), algorithm: rs256, key: first, kid: "k1", accepted: true, fetches: 1},
		{name: "old certificate, new key at the JwksUri", secrets: []*storage_models.Secret{certificateSecret(t, first)},
			published: keySet(jwk(second, withKid("k2"))), algorithm: rs256, key: second, kid: "k2", accepted: true, fetches: 1},
		{name: "certificate, JwksUri fails", secrets: []*storage_models.Secret{certificateSecret(t, first)},
			published: keySet(), status: http.StatusInternalServerError, algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "JwksUri fails", published: keySet(jwk(first, withKid("k1"))), status: http.StatusInternalServerError,
			algorithm: rs256, key: first, kid: "k1", fetches: 1},
		{name: "JwksUri without private_key_jwt", published: keySet(jwk(first, withKid("k1"))), withoutAssertions: true,
			algorithm: rs256, key: first, kid: "k1"},
		{name: "Jwks without private_key_jwt", jwks: keySet(jwk(first, withKid("k1"))), withoutAssertions: true,
			algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "Jwks and JwksUri", jwks: keySet(jwk(first, withKid("k1"))), published: keySet(jwk(first, withKid("k1"))),
			algorithm: rs256, key: first, kid: "k1"},
		{name: "other alg", secrets: secrets(jwk(first, map[string]any{"kid": "k1", "alg": "PS256"})), algorithm: rs256, key: first, kid: "k1"},
		{name: "for encryption", secrets: secrets(jwk(first, map[string]any{"kid": "k1", "use": "enc"})), algorithm: rs256, key: first, kid: "k1"},
		{name: "expired", secrets: []*storage_models.Secret{expiring(time.Now().Add(-time.Minute))}, algorithm: rs256, key: first, kid: "k1"},
		{name: "expires later", secrets: []*storage_models.Secret{expiring(time.Now().Add(time.Hour))}, algorithm: rs256, key: first, kid: "k1", accepted: true},
		{name: "expired, replaced under its key id", secrets: []*storage_models.Secret{expiring(time.Now().Add(-time.Minute)), jwkSecret(jwk(second, withKid("k1")))},
			algorithm: rs256, key: second, kid: "k1", accepted: true},
		{name: "beside a nil record", secrets: append([]*storage_models.Secret{nil}, secrets(jwk(first, withKid("k1")))...),
			algorithm: rs256, key: first, kid: "k1", accepted: true},
	})
}
