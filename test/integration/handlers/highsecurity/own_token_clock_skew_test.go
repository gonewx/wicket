// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package highsecurity

import (
	"net/http"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// TestHighSecurityProfileToleratesTheClockOfTheIssuer covers the tokens the
// server issued itself; the limits of the profile are about what clients send.
func TestHighSecurityProfileToleratesTheClockOfTheIssuer(t *testing.T) {
	t.Parallel()
	var signer *integration_common.TokenSigner
	r := newRotationScene(t, rotationOptions{configure: func(p *integration_common.WicketPipeline) {
		signer = p.AddTokenSigner(t, jwa.PS256())
	}})
	issued, body := r.machineToken()
	requireSigned(t, "client_credentials", issued, body, "PS256", "access_token")

	for _, tc := range integration_common.ClockSkewCases() {
		token := signer.Resign(t, issued.field("access_token"), tc.Changes(time.Now().Unix()))
		answer := r.post(integration_common.IntrospectionEndpoint, map[string][]string{
			"token": {token}, "client_id": {signedApi}, "client_secret": {sharedSecret},
		}, nil)
		if active, _ := answer.body["active"].(bool); answer.status != http.StatusOK || active != tc.Accepted {
			t.Errorf("%s: status %d active %v, want 200 and %v", tc.Name, answer.status, active, tc.Accepted)
		}
	}
}
