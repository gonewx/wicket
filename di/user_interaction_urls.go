// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"strings"

	config_options "github.com/gonewx/wicket/config/options"
	optspkg "github.com/gonewx/wicket/di/options"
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

// validateUserInteractionUrls rejects an ErrorUrl or LogoutUrl starting with
// "~//" or "~/\". utils.IsLocalUrl treats such a value as non-local, so the
// authorize error and end session results would redirect to it verbatim
// instead of resolving it against the base URL.
func validateUserInteractionUrls(options *config_options.WicketOptions) error {
	if options == nil || options.UserInteraction == nil {
		return nil
	}
	fields := []struct {
		name  string
		value string
	}{
		{"ErrorUrl", options.UserInteraction.ErrorUrl},
		{"LogoutUrl", options.UserInteraction.LogoutUrl},
	}
	for _, field := range fields {
		if strings.HasPrefix(field.value, "~//") || strings.HasPrefix(field.value, `~/\`) {
			return fmt.Errorf("UserInteraction.%s \"%s\" starts with \"~//\" or \"~/\\\" and is not a local address", field.name, field.value)
		}
	}
	return nil
}

// requireUserInteractionUrls fails assembly when a WicketOptions value bound to
// the configuration carries an ErrorUrl or LogoutUrl of the "~//" or "~/\"
// form. Values changed after Freeze are not checked.
func (c *ServerConfig) requireUserInteractionUrls() {
	c.highSecurityProfileOptionsMu.Lock()
	bound := append([]*config_options.WicketOptions(nil), c.highSecurityProfileOptions...)
	c.highSecurityProfileOptionsMu.Unlock()
	for _, options := range bound {
		if err := userInteractionUrlsValidator.Validate(optspkg.DefaultName, options); err != nil {
			panic(fmt.Sprintf("%v; write it as \"~/path\" (a single slash after \"~\")", err))
		}
	}
}
