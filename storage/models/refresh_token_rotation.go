// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

// RefreshTokenRotation links a consumed refresh token to the one issued in
// its place.
type RefreshTokenRotation struct {
	// RotatedTo is the key the refresh token issued when this one was
	// redeemed is stored under (see storage.HandleKey); with HandleStorageRaw
	// it is the handle itself, as in records of earlier versions. It is written only when the host keeps redeemed refresh
	// tokens marked as consumed (ConsumedTime set) and is "" otherwise,
	// including on a token that was revoked rather than redeemed. Once a
	// replay of the token has been answered without revoking the tokens
	// issued after it completely, it can lead to a later one of them. A
	// persistence adapter has to keep this field; losing it keeps a replay
	// from revoking the tokens issued after the replayed one.
	RotatedTo string
}
