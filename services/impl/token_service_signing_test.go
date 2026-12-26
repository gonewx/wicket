// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/signing"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

// turningStore answers its first read with one credential and every later
// one with another.
type turningStore struct{ first, later *tokens.SigningCredentials }

func (s *turningStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	credential := s.first
	s.first = s.later
	return credential, nil
}

func ecCredential(t *testing.T, algorithm string, curve elliptic.Curve) *tokens.SigningCredentials {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	credential, err := tokens.NewSigningCredentials(key, tokens.WithAlgorithm(algorithm), tokens.WithKid(algorithm))
	require.NoError(t, err)
	return credential
}

// A host that builds its handlers itself may sign access tokens and identity
// tokens with different keys.
func TestServicesOfDifferentKeysDoNotShareTheCredentialOfARequest(t *testing.T) {
	t.Parallel()

	of := func(kid string) *KeyMaterialService {
		credential := &tokens.SigningCredentials{Algorithm: "ES256", Kid: kid}
		return NewKeyMaterialService([]storage.SigningCredentialStore{&turningStore{
			first: credential, later: &tokens.SigningCredentials{Algorithm: "ES256", Kid: kid + " later"},
		}}, nil, nil, nil)
	}
	one, another := of("one"), of("another")
	ctx := signing.ForRequest(context.Background())
	for range 2 {
		for _, allowed := range [][]string{nil, {"ES256"}} {
			for want, service := range map[string]*KeyMaterialService{"one": one, "another": another} {
				credential, err := service.GetSigningCredentials(ctx, allowed)
				require.NoError(t, err)
				require.Equal(t, want, credential.Kid)
			}
		}
	}
}

func TestShareSelectionsOnlyWithAUsableSource(t *testing.T) {
	t.Parallel()

	type config struct{ name string }
	shared := &config{"server"}
	var none *config
	for name, tc := range map[string]struct {
		one, another any
		shared       bool
	}{
		"the same pointer":                  {shared, shared, true},
		"pointers to equal values":          {&config{"server"}, &config{"server"}, false},
		"nil":                               {nil, nil, false},
		"nil pointer":                       {none, none, false},
		"slice":                             {[]string{"a"}, []string{"a"}, false},
		"map":                               {map[string]int{}, map[string]int{}, false},
		"function":                          {func() {}, func() {}, false},
		"slice in an interface in a struct": {struct{ v any }{[]int{1}}, struct{ v any }{[]int{1}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := signing.ForRequest(context.Background())
			serve := func(kid string, source any) string {
				service := NewKeyMaterialService([]storage.SigningCredentialStore{&turningStore{
					first: &tokens.SigningCredentials{Algorithm: "ES256", Kid: kid}, later: &tokens.SigningCredentials{Algorithm: "ES256", Kid: "later"},
				}}, nil, nil, nil)
				service.ShareSelections(source)
				var got string
				// The second answer is the credential the first one selected.
				for range 2 {
					credential, err := service.GetSigningCredentials(ctx, nil)
					require.NoError(t, err)
					got = credential.Kid
				}
				return got
			}
			want := "another"
			if tc.shared {
				want = "one"
			}
			require.Equal(t, "one", serve("one", tc.one))
			require.Equal(t, want, serve("another", tc.another))
		})
	}
}

// A host may issue tokens in a handler of its own, where nothing keeps the
// credential between the hashes and the signature.
func TestAnIdentityTokenIsNotSignedWithAnotherAlgorithmThanItsHashes(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		ctx    context.Context
		issued bool
	}{
		"handler of the host":    {context.Background(), false},
		"endpoint of the server": {signing.ForRequest(context.Background()), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := config_options.NewWicketOptions()
			keys := NewKeyMaterialService([]storage.SigningCredentialStore{&turningStore{
				first: ecCredential(t, "ES256", elliptic.P256()), later: ecCredential(t, "ES384", elliptic.P384()),
			}}, nil, nil, nil)
			svc := NewTokenService(nil, nil, NewTokenCreationService(keys, fixedClock{}, options, slog.New(slog.DiscardHandler)), fixedClock{}, keys, options, nil, nil, nil)
			request := scopedRequest(principal(aliceClaims()...), scopedResources(nil, nil, nil), "s1")
			request.AccessTokenToHash = "access"

			token, err := svc.CreateIdentityToken(tc.ctx, request)
			require.NoError(t, err)
			require.Equal(t, []string{"ES256"}, token.AllowedSigningAlgorithms)
			signed, err := svc.CreateSecurityToken(tc.ctx, token)
			if tc.issued {
				require.NoError(t, err)
				require.NotEmpty(t, signed)
				return
			}
			require.ErrorContains(t, err, "ES256")
			require.Empty(t, signed)
		})
	}
}
