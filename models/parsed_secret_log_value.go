// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import "log/slog"

var _ slog.LogValuer = ParsedSecret{}

// LogValue renders the secret's id and type only, leaving out the credential
// and its properties when a parsed secret is handed to slog directly.
func (s ParsedSecret) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", s.Id),
		slog.String("type", s.Type),
	)
}
