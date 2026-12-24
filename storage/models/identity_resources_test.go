// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"slices"
	"testing"
)

// OIDC Core section 5.4: the claims each standard scope requests.
func TestPhoneAndAddressIdentityResources(t *testing.T) {
	t.Parallel()

	if got := IdentityResourcesPhone().UserClaims; !slices.Equal(got, []string{"phone_number", "phone_number_verified"}) {
		t.Fatalf("phone claims = %v", got)
	}
	address := IdentityResourcesAddress()
	if !slices.Equal(address.UserClaims, []string{"address"}) || address.DisplayName != "Your postal address" {
		t.Fatalf("address = %v, %q", address.UserClaims, address.DisplayName)
	}
}
