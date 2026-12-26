// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestBackchannelUserCode(t *testing.T) {
	check := func(v *validators_models.BackchannelAuthenticationUserValidationContext) error {
		if len(v.UserCode) > 100 {
			t.Error("the validator is asked about a code that is too long")
		}
		switch v.UserCode {
		case "":
			return wicket.BackchannelAuthenticationErrorsMissingUserCode
		case "1234":
			return nil
		}
		return fmt.Errorf("alice: %w", wicket.BackchannelAuthenticationErrorsInvalidUserCode)
	}
	h := tokenServer(t, func(s *setup) {
		s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{check})
		s.options.BackchannelAuthentication.UserCodeParameterSupported = true
	})
	for code, want := range map[string]any{"": "missing_user_code", "9999": "invalid_user_code", "1234": nil, strings.Repeat("1", 101): "invalid_request"} {
		status, body := post(h, "/connect/ciba", "scope", "openid", "login_hint", "alice", "user_code", code)
		if body["error"] != want || (status == 200) != (want == nil) || want != nil && status != 400 {
			t.Errorf("%q: %d %v", code, status, body)
		}
	}
	if status, body := post(tokenServer(t, func(s *setup) { s.config.SetBackchannelAuthenticationUserValidator(cibaUsers{check}) }), "/connect/ciba", "scope", "openid", "login_hint", "alice", "user_code", "9999"); status != 400 || body["error"] != "invalid_user_code" {
		t.Errorf("not advertised: %d %v", status, body)
	}
	if got := discovery(h)["backchannel_user_code_parameter_supported"]; got != true {
		t.Errorf("discovery: %v", got)
	}
	if got := discovery(tokenServer(t, func(*setup) {}))["backchannel_user_code_parameter_supported"]; got == true {
		t.Error("discovery advertises user_code by default")
	}
}
