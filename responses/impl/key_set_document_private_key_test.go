// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	core_models "github.com/gonewx/wicket/models"
)

// A private or symmetric key registered as a validation key by mistake never
// reaches the public key set document.
func TestCreateJwkDocumentNeverPublishesSecretMaterial(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	var logs bytes.Buffer
	g := &DiscoveryResponseGenerator{
		keys: staticValidationKeys{keys: []*core_models.SecurityKeyInfo{
			{Key: rsaKey, SigningAlgorithm: "RS256", KeyId: "rsa"},
			{Key: []byte(strings.Repeat("s", 32)), SigningAlgorithm: "HS256", KeyId: "symmetric"},
			{Key: ecKey, SigningAlgorithm: "ES256"},
		}},
		logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}

	docs, err := g.CreateJwkDocument(context.Background())
	require.NoError(t, err)
	require.Len(t, docs, 2, "the symmetric key is left out")
	for _, doc := range docs {
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(raw, &fields))
		for _, secret := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			require.NotContains(t, fields, secret)
		}
		require.NotEmpty(t, fields["kid"])
	}
	require.Contains(t, logs.String(), "symmetric", "the omission is logged")
}
