// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"

	config_options "github.com/gonewx/wicket/config/options"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/utils"
)

// userInteractionUrlsValidator checks the interaction addresses of a
// WicketOptions value. It is not registered in the container: the options are
// materialized while the root is built, before the host sets them, so Freeze
// runs it over the bound values instead.
var userInteractionUrlsValidator = optspkg.NewValidateOptions(
	optspkg.DefaultName,
	validateUserInteractionUrls,
	optspkg.DefaultValidationFailureMessage,
)

const (
	tildePathHint = "write it as \"~/path\" (\"~\" then a single slash, with nothing before \"~\" and no control characters)"
	rootPathHint  = "write it as \"/path\" (the device authorization response appends it to the base URL without resolving \"~/\")"
)

// validateUserInteractionUrls rejects an interaction address that starts with
// "~", once leading ASCII control characters and spaces (bytes up to 0x20) are
// skipped. For LoginUrl, ConsentUrl, ErrorUrl and LogoutUrl only a value that
// is not local per utils.IsLocalUrl is rejected: "~", "~error", "~\error",
// "~//error", "~/\error", a "~/" value holding a control character, or such a
// value behind leading whitespace. The interaction results use a non-local
// value verbatim instead of resolving it against the base URL, and browsers
// strip the leading bytes the check skips; the error suggests the "~/path"
// form. DeviceVerificationUrl is rejected whenever it starts with "~", local
// "~/" values included: the device authorization response appends a local
// value to the base URL without resolving "~/", so the error suggests "/path".
// Values that do not start with "~" (such as "//host" or "/\host") are not
// checked.
func validateUserInteractionUrls(options *config_options.WicketOptions) error {
	if options == nil || options.UserInteraction == nil {
		return nil
	}
	ui := options.UserInteraction
	fields := []struct {
		name  string
		value string
	}{
		{"LoginUrl", ui.LoginUrl},
		{"ConsentUrl", ui.ConsentUrl},
		{"ErrorUrl", ui.ErrorUrl},
		{"LogoutUrl", ui.LogoutUrl},
	}
	for _, field := range fields {
		if startsWithTilde(field.value) && !utils.IsLocalUrl(field.value) {
			return fmt.Errorf("UserInteraction.%s \"%s\" starts with \"~\" and is not a local address; %s", field.name, field.value, tildePathHint)
		}
	}
	if startsWithTilde(ui.DeviceVerificationUrl) {
		return fmt.Errorf("UserInteraction.DeviceVerificationUrl \"%s\" starts with \"~\"; %s", ui.DeviceVerificationUrl, rootPathHint)
	}
	return nil
}

// startsWithTilde reports whether value starts with "~" once leading bytes up
// to 0x20 (ASCII control characters and space) are skipped.
func startsWithTilde(value string) bool {
	i := 0
	for i < len(value) && value[i] <= 0x20 {
		i++
	}
	return i < len(value) && value[i] == '~'
}

// requireUserInteractionUrls fails assembly when a WicketOptions value bound to
// the configuration carries an interaction address that
// validateUserInteractionUrls rejects. Values changed after Freeze are not
// checked.
func (c *ServerConfig) requireUserInteractionUrls() {
	c.highSecurityProfileOptionsMu.Lock()
	bound := append([]*config_options.WicketOptions(nil), c.highSecurityProfileOptions...)
	c.highSecurityProfileOptionsMu.Unlock()
	for _, options := range bound {
		if err := userInteractionUrlsValidator.Validate(optspkg.DefaultName, options); err != nil {
			panic(err.Error())
		}
	}
}
