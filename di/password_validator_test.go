// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type passwordRequests func(*validators_contexts.ResourceOwnerPasswordValidationContext) error

func (f passwordRequests) Validate(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	return f(c)
}

func TestResourceOwnerValidatorRefusals(t *testing.T) {
	const failed = "resource owner password validator failed"
	const noResult = "resource owner password validator left no result"
	set := func(err error, description string) passwordRequests {
		return func(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
			c.Result = validators_models.NewGrantValidationResult(validators_models.WithGrantValidationResultPrincipal(user("alice")))
			c.Result.Error, c.Result.Description = err, description
			return nil
		}
	}
	for name, tc := range map[string]struct {
		validate          passwordRequests
		want, description string
		log               string
	}{
		"leaves the refusal it starts with": {func(*validators_contexts.ResourceOwnerPasswordValidationContext) error { return nil }, "invalid_grant", "invalid_username_or_password", ""},
		"sets an error of the protocol":     {set(wicket.TokenErrorsInvalidScope, "ask again"), "invalid_scope", "ask again", ""},
		"sets a wrapped error of the protocol": {
			set(fmt.Errorf("secret detail: %w", wicket.TokenErrorsAccessDenied), ""), "access_denied", "invalid_username_or_password", "",
		},
		"sets another error": {set(errors.New("secret detail"), "ask again"), "invalid_grant", "ask again", failed},
		"returns a wrapped error of the protocol": {func(*validators_contexts.ResourceOwnerPasswordValidationContext) error {
			return fmt.Errorf("secret detail: %w", wicket.TokenErrorsAccessDenied)
		}, "access_denied", "invalid_username_or_password", ""},
		"returns another error": {func(*validators_contexts.ResourceOwnerPasswordValidationContext) error {
			return errors.New("secret detail")
		}, "invalid_grant", "invalid_username_or_password", failed},
		"accepts and returns an error": {func(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
			_ = set(nil, "secret detail")(c)
			return errors.New("secret detail")
		}, "invalid_grant", "invalid_username_or_password", failed},
		"empties the result": {func(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
			c.Result = &validators_models.GrantValidationResult{Subject: user("alice")}
			return nil
		}, "invalid_grant", "invalid_username_or_password", noResult},
		"drops the result": {func(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
			c.Result = nil
			return nil
		}, "invalid_grant", "invalid_username_or_password", noResult},
		"drops the result and returns an error": {func(c *validators_contexts.ResourceOwnerPasswordValidationContext) error {
			c.Result = nil
			return errors.New("secret detail")
		}, "invalid_grant", "invalid_username_or_password", failed},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			h := tokenServer(t, func(s *setup) {
				s.config.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
				s.config.SetResourceOwnerValidator(tc.validate)
			})
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic: %v", r)
				}
			}()
			code, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "api.read")
			if code != 400 || body["error"] != tc.want || body["error_description"] != tc.description || body["access_token"] != nil {
				t.Errorf("%d %v", code, body)
			}
			if strings.Contains(logs.String()+fmt.Sprint(body), "secret detail") {
				t.Errorf("the text of the error is logged or sent: %v\n%s", body, logs)
			}
			requireValidatorLog(t, logs.String(), tc.log)
		})
	}
}

// requireValidatorLog checks that of the records about a validator of the host
// logs holds the one with message, or none when it is empty.
func requireValidatorLog(t *testing.T, logs, message string) {
	t.Helper()
	for _, name := range []string{"custom request validator", "extension grant validator", "resource owner password validator"} {
		for _, what := range []string{" failed", " left no result"} {
			if got := strings.Contains(logs, "msg=\""+name+what+"\""); got != (name+what == message) {
				t.Errorf("%q logged: %v, want %q in %s", name+what, got, message, logs)
			}
		}
	}
	if strings.HasSuffix(message, " failed") != strings.Contains(logs, "errorType=*errors.errorString") {
		t.Errorf("%q with the wrong type of error: %s", message, logs)
	}
}

// The built-in validator that refuses every password stays recognisable when
// the host sets it itself.
func TestDiscoveryOfThePasswordGrant(t *testing.T) {
	for name, tc := range map[string]struct {
		configure func(*setup)
		listed    bool
	}{
		"no validator": {func(*setup) {}, false},
		"the built-in one": {func(s *setup) {
			s.config.SetResourceOwnerValidator(validators_impl.NewNotSupportedResourceOwnerPasswordValidator(slog.New(slog.DiscardHandler)))
		}, false},
		"one of the host": {func(s *setup) { s.config.SetResourceOwnerValidator(passwords{}) }, true},
	} {
		h := tokenServer(t, tc.configure)
		grants, _ := discovery(h)["grant_types_supported"].([]any)
		if len(grants) == 0 || slices.Contains(grants, any("password")) != tc.listed {
			t.Errorf("%s: %v", name, grants)
		}
		code, body := post(h, "/connect/token", "grant_type", "password", "username", "a", "password", "b", "scope", "api.read")
		if tc.listed && code != 200 || !tc.listed && (code != 400 || body["error"] != "unsupported_grant_type") {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
}
