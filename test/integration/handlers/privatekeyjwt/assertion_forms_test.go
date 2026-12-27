// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package privatekeyjwt

import (
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func TestFormsOfAnAssertion(t *testing.T) {
	s, registry := enabledScene(t)
	key := integration_common.TokenKey{Private: s.key.private, Algorithm: "ES256"}
	for _, form := range integration_common.TokenForms() {
		if form.Verdict == integration_common.TokenAccepted {
			continue
		}
		mustBeInvalidClient(t, form.Name, s.tokenWith(form.Of(key, s.assertion(assertionClientId))))
	}
	require.Zero(t, registry.registers.Load(), "a refused assertion reached the replay registry")

	require.NotEmpty(t, s.tokenWith(key.SignAgain(s.assertion(assertionClientId))).field("access_token"))
}
