// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

// SetRevokeOnlineRefreshTokensOnLogout declares whether the online refresh
// tokens of a browser session (those whose authorized scopes do not hold
// offline_access) are revoked when the session logs out through the
// end-session endpoint. While it is in effect, a refresh token created without
// offline_access records the browser session its access token was issued in,
// and the end-session callback, when the browser loads it, removes the online
// refresh tokens of the session its logout context names, once that context
// passes the session check back-channel logout applies (the session exists and
// has not expired, a subject the context names is the session's, and a client
// of the context is recorded for the session). Refresh tokens holding
// offline_access are kept, as are the other grants of the session. It requires
// server-side sessions and a session with a recorded client: without them
// there is no callback to load. The built-in issuance creates a refresh token
// only when offline_access was requested, so it affects only online refresh
// tokens written by a host's own services, extension grants or migrated data;
// a refresh token created before it was declared records no session and is not
// revoked. The store removal is not cancelled with the request; reading the
// logout context and the session lookup are. A failed revocation is logged
// without failing the callback. The high security profile turns it on as well
// (see RevokeOnlineRefreshTokensOnLogout). Off by default. It needs no further
// seam and adds no Freeze requirement. It must be called before Freeze.
func (c *ServerConfig) SetRevokeOnlineRefreshTokensOnLogout(revoke bool) {
	if c.frozen {
		panic("SetRevokeOnlineRefreshTokensOnLogout must not be called after Freeze")
	}
	c.onlineRefreshTokenRevocationOnLogout = revoke
}

// RevokeOnlineRefreshTokensOnLogout reports whether the online refresh tokens
// of a browser session are revoked when it logs out: declared so, or the high
// security profile is enabled.
func (c *ServerConfig) RevokeOnlineRefreshTokensOnLogout() bool {
	return c != nil && (c.onlineRefreshTokenRevocationOnLogout || c.HighSecurityProfileEnabled())
}
