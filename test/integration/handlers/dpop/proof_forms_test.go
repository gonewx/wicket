// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func TestFormsOfAProof(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	proof := newProofKey(t)
	key := integration_common.TokenKey{Private: proof.private, Algorithm: "ES256"}
	for _, form := range integration_common.TokenForms() {
		if form.Verdict == integration_common.TokenAccepted {
			continue
		}
		requireError(t, form.Name, s.token(passwordRequest(secretClientId), form.Of(key, s.proof(proof, proofSpec{}))), "invalid_dpop_proof")
	}
	require.Zero(t, s.registry.registers.Load(), "a refused proof reached the replay registry")

	s.requireIssued("a proof signed by hand", s.token(passwordRequest(secretClientId), key.SignAgain(s.proof(proof, proofSpec{}))), false)
}
