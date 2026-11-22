// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import "log/slog"

var _ slog.LogValuer = Client{}

// LogValue renders the client id, protocol type and enabled flag only, leaving
// out secrets, notification tokens, the pairwise salt and properties when a
// client is handed to slog directly.
func (c Client) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("client_id", c.ClientId),
		slog.String("protocol_type", c.ProtocolType),
		slog.Bool("enabled", c.Enabled),
	)
}
