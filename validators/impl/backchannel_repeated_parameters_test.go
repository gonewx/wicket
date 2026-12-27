// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
)

func TestBackchannelValidatorRefusesRepeatedParameters(t *testing.T) {
	s := newCIBAObjectScene(t)
	client := s.client(false)
	valid := func() url.Values { return url.Values{"scope": {"openid api"}, "login_hint": {"alice"}} }

	for _, name := range []string{"scope", "acr_values", "binding_message", "client_notification_token", "id_token_hint",
		"login_hint", "login_hint_token", "requested_expiry", "user_code", "request"} {
		for form, list := range map[string][]string{"values": {"1", "1"}, "empty": {"", ""}, "one empty": {"1", ""}} {
			t.Run(name+"/"+form, func(t *testing.T) {
				values := valid()
				values[name] = list
				result := s.inner.Validate(context.Background(), values, client)
				require.Equal(t, wicket.TokenErrorsInvalidRequest, result.Error)
				require.Equal(t, name+" must not be repeated", result.Description)
			})
		}
	}
	t.Run("may be repeated", func(t *testing.T) {
		values := valid()
		values["resource"] = []string{cibaResourceOne, cibaResourceTwo}
		values["vendor_hint"] = []string{"a", "b"}
		require.NoError(t, s.inner.Validate(context.Background(), values, client).Error)
	})
	t.Run("next to a verified request object", func(t *testing.T) {
		values := url.Values{"request": {s.signed(s.claims(nil))}, "scope": {"openid", "openid"}, "login_hint": {"a", "b"}}
		require.NoError(t, s.decorated.Validate(context.Background(), values, client).Error)
	})
}
