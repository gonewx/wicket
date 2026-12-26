// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// describe names the options without the client secret. The endpoints are left
// out because a host may have put a credential into their query.
func (o Options) describe() string {
	callback := ""
	if o.RemoteOptions != nil {
		callback = o.CallbackPath()
	}
	secret := ""
	if o.clientSecret != "" {
		secret = "[redacted]"
	}
	return fmt.Sprintf("oauth.Options{ClientId:%q ClientSecret:%q CallbackPath:%q}", o.clientId, secret, callback)
}

// String describes the options without the client secret.
func (o Options) String() string { return o.describe() }

// Format writes the same description for every verb.
func (o Options) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, o.describe()) }

// LogValue is the same description for slog.
func (o Options) LogValue() slog.Value { return slog.StringValue(o.describe()) }

// MarshalJSON is the same description as a JSON string.
func (o Options) MarshalJSON() ([]byte, error) { return json.Marshal(o.describe()) }
