// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// TestCertificateSubjectNeedsTheMethodThatReadsIt registers a certificate
// subject with a method that would never look at it.
func TestCertificateSubjectNeedsTheMethodThatReadsIt(t *testing.T) {
	t.Parallel()
	host := integration_common.NewClientRegistrationHost(t, integration_common.ClientRegistrationHostOptions{})
	for name, value := range map[string]string{
		"tls_client_auth_subject_dn": "CN=app",
		"tls_client_auth_san_dns":    "app.example",
		"tls_client_auth_san_uri":    "https://app.example",
		"tls_client_auth_san_ip":     "192.0.2.1",
		"tls_client_auth_san_email":  "app@app.example",
	} {
		for _, method := range []string{"", `"token_endpoint_auth_method":"client_secret_basic",`, `"token_endpoint_auth_method":"none",`} {
			answer := register(t, host, `{"grant_types":["authorization_code"],"redirect_uris":["https://app.example/cb"],`+method+`"scope":"api","`+name+`":"`+value+`"}`, "")
			require.Equal(t, http.StatusBadRequest, answer.status, answer.raw)
			require.Equal(t, "invalid_client_metadata", answer.field("error"), answer.raw)
		}
	}
	answer := register(t, host, `{"grant_types":["authorization_code"],"redirect_uris":["https://app.example/cb"],"scope":"api"}`, "")
	require.Equal(t, http.StatusCreated, answer.status, answer.raw)
}
