// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package jwt

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"weak"

	jwxjwt "github.com/lestrrat-go/jwx/v3/jwt"
)

// optionsWithoutEffect are the fields of Options the handler does not act on.
// It never retrieves metadata, so none of them adds a key or a check.
var optionsWithoutEffect = []string{
	"Authority",
	"MetadataAddress",
	"RequireHttpsMetadata",
	"BackchannelHttpHandler",
	"RefreshOnIssuerKeyNotFound",
	"RefreshInterval",
	"AutomaticRefreshInterval",
}

// InitializeHandler prepares the options loaded for the scheme: it applies
// Options.ValidateOptions and warns about settings that have no effect.
func (h *Handler) InitializeHandler() error {
	if h.Options == nil {
		return nil
	}
	h.warnOptionsWithoutEffect()
	if len(h.Options.ValidateOptions) == 0 {
		return nil
	}

	// The options may be shared by concurrent requests: work on copies.
	options := *h.Options
	parameters := NewTokenValidationParameters()
	if options.TokenValidationParameters != nil {
		*parameters = *options.TokenValidationParameters
	}
	validate := presentOptions(options.ValidateOptions)
	if resetsValidators(validate) {
		// Only ValidateLifetime turns the lifetime checks off.
		validate = append(validate, jwxjwt.WithResetValidators(false))
		h.warnOnce("jwt.WithResetValidators(true) in the JWT bearer option ValidateOptions is ignored; TokenValidationParameters.ValidateLifetime decides whether the lifetime of a token is checked")
	}
	parameters.loaded = h.Options
	parameters.ValidateOptions = append(validate, presentOptions(parameters.ValidateOptions)...)
	options.TokenValidationParameters = parameters
	h.Options = &options
	return nil
}

// presentOptions returns a new slice holding the options that are not nil.
func presentOptions(options []jwxjwt.ValidateOption) []jwxjwt.ValidateOption {
	present := make([]jwxjwt.ValidateOption, 0, len(options)+1)
	for _, option := range options {
		if option != nil {
			present = append(present, option)
		}
	}
	return present
}

func resetsValidators(options []jwxjwt.ValidateOption) bool {
	reset := false
	for _, option := range options {
		if option.Ident() == jwxjwt.WithResetValidators(true).Ident() {
			_ = option.Value(&reset)
		}
	}
	return reset
}

func (h *Handler) warnOptionsWithoutEffect() {
	value := reflect.ValueOf(h.Options).Elem()
	var set []string
	for _, name := range optionsWithoutEffect {
		if !value.FieldByName(name).IsZero() {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return
	}
	h.warnOnce("JWT bearer options that have no effect are set: the handler retrieves neither metadata nor keys; set TokenValidationParameters.Keys and TokenValidationParameters.ValidIssuer",
		slog.String("options", strings.Join(set, ",")))

	parameters := h.Options.TokenValidationParameters
	namesIssuer := !value.FieldByName("Authority").IsZero() || !value.FieldByName("MetadataAddress").IsZero()
	if namesIssuer && parameters != nil && parameters.ValidIssuer == "" && parameters.Keys != nil && parameters.Keys.Len() > 0 {
		h.warnOnce("the issuer of JWT bearer tokens is not checked: Authority and MetadataAddress do not set it and TokenValidationParameters.ValidIssuer is empty, so a token of any issuer signed with a configured key is accepted unless ValidateOptions, a validator or an event of the host checks the issuer; set TokenValidationParameters.ValidIssuer")
	}
}

// maxReportsPerWarning bounds how many options instances a warning is logged
// for, for a host that makes new options for every request.
const maxReportsPerWarning = 16

type optionsWarning struct{ scheme, message string }

var (
	reportedWarningsMu sync.Mutex
	reportedWarnings   = map[optionsWarning]map[weak.Pointer[Options]]struct{}{}
)

// warnOnce logs message once for the options instance the handler loaded, so
// that every server of a process reports its own configuration although a
// handler is built for every request. It has to be called before h.Options is
// replaced by a copy.
func (h *Handler) warnOnce(message string, attributes ...slog.Attr) {
	h.warnOnceFor(h.Options, message, attributes...)
}

// warnOnceFor is warnOnce for the given options instance, which has to be the
// one that was loaded.
func (h *Handler) warnOnceFor(options *Options, message string, attributes ...slog.Attr) {
	if h.Logger == nil || !h.Logger.Enabled(context.Background(), slog.LevelWarn) {
		return
	}
	warning := optionsWarning{message: message}
	if h.Scheme != nil {
		warning.scheme = h.Scheme.Name
	}
	instance := weak.Make(options)

	reportedWarningsMu.Lock()
	reported := reportedWarnings[warning]
	if reported == nil {
		reported = map[weak.Pointer[Options]]struct{}{}
		reportedWarnings[warning] = reported
	}
	_, seen := reported[instance]
	report := !seen && len(reported) < maxReportsPerWarning
	if report {
		reported[instance] = struct{}{}
	}
	reportedWarningsMu.Unlock()

	if report {
		h.Logger.LogAttrs(context.Background(), slog.LevelWarn, message, append([]slog.Attr{slog.String("scheme", warning.scheme)}, attributes...)...)
	}
}
