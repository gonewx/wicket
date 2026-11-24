// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package revocation

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// introspectHandle introspects a reference handle as api1 and returns the
// response, which must be active.
func (f *reuseFixture) introspectHandle(t *testing.T, handle string) gjson.Result {
	t.Helper()
	require.NotContains(t, handle, ".", "expected a reference handle, got %q", handle)
	request, err := http.NewRequest(http.MethodPost, f.TestServer.URL+integration_common.IntrospectionEndpoint, strings.NewReader(url.Values{"token": {handle}}.Encode()))
	require.NoError(t, err)
	request.SetBasicAuth("api1", secret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := f.BackChannelClient.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode, "introspection: %s", body)
	result := gjson.ParseBytes(body)
	require.True(t, result.Get("active").Bool(), "introspection: %s", body)
	return result
}

// requireFreshJtis checks that every result carries a non-empty jti and that
// no two of them share one.
func requireFreshJtis(t *testing.T, results ...gjson.Result) {
	t.Helper()
	seen := map[string]bool{}
	for _, r := range results {
		jti := r.Get("jti").String()
		require.NotEmpty(t, jti, "missing jti: %s", r.Raw)
		require.False(t, seen[jti], "jti %q reused: %s", jti, r.Raw)
		seen[jti] = true
	}
}

func requireNoJti(t *testing.T, results ...gjson.Result) {
	t.Helper()
	for _, r := range results {
		require.False(t, r.Get("jti").Exists(), "unexpected jti: %s", r.Raw)
	}
}

// TestRefreshReuseJwtIdFollowsClientConfiguration: while a client does not
// update claims on refresh, an access token reissued from a refresh token
// carries a jti exactly when the client has IncludeJwtId at the time of the
// exchange, freshly generated each time, whatever it had when the refresh
// token was issued.
func TestRefreshReuseJwtIdFollowsClientConfiguration(t *testing.T) {
	t.Run("jwt off to on", func(t *testing.T) {
		f := newReuseFixture(t)
		access, refresh := f.issue(t, reuseJwtIdOffToOn)
		original := jwtPayload(t, access)
		requireNoJti(t, original)

		f.clients[reuseJwtIdOffToOn].IncludeJwtId = true

		first, refresh := f.refresh(t, reuseJwtIdOffToOn, refresh)
		second, _ := f.refresh(t, reuseJwtIdOffToOn, refresh)
		requireFreshJtis(t, jwtPayload(t, first), jwtPayload(t, second))
	})

	t.Run("jwt on to off", func(t *testing.T) {
		f := newReuseFixture(t)
		access, refresh := f.issue(t, reuseJwtIdOnToOff)
		requireFreshJtis(t, jwtPayload(t, access))

		f.clients[reuseJwtIdOnToOff].IncludeJwtId = false

		first, refresh := f.refresh(t, reuseJwtIdOnToOff, refresh)
		second, _ := f.refresh(t, reuseJwtIdOnToOff, refresh)
		requireNoJti(t, jwtPayload(t, first), jwtPayload(t, second))
	})

	t.Run("reference on to off", func(t *testing.T) {
		f := newReuseFixture(t)
		require.True(t, f.clients[reuseRoclientReference].IncludeJwtId, "roclient.reference defaults to IncludeJwtId")
		access, refresh := f.issue(t, reuseRoclientReference)
		requireFreshJtis(t, f.introspectHandle(t, access))

		f.clients[reuseRoclientReference].IncludeJwtId = false

		first, refresh := f.refresh(t, reuseRoclientReference, refresh)
		second, _ := f.refresh(t, reuseRoclientReference, refresh)
		requireNoJti(t, f.introspectHandle(t, first), f.introspectHandle(t, second))
	})

	t.Run("reference off to on", func(t *testing.T) {
		f := newReuseFixture(t)
		f.clients[reuseRoclientReference].IncludeJwtId = false
		access, refresh := f.issue(t, reuseRoclientReference)
		original := f.introspectHandle(t, access)
		requireNoJti(t, original)

		f.clients[reuseRoclientReference].IncludeJwtId = true

		first, refresh := f.refresh(t, reuseRoclientReference, refresh)
		second, _ := f.refresh(t, reuseRoclientReference, refresh)
		requireFreshJtis(t, f.introspectHandle(t, first), f.introspectHandle(t, second))
	})

	// With claims updated on refresh the token is assembled anew from the
	// current configuration, as before.
	t.Run("update on refresh", func(t *testing.T) {
		f := newReuseFixture(t)
		access, refresh := f.issue(t, reuseJwtIdUpdate)
		original := jwtPayload(t, access)
		requireNoJti(t, original)

		f.clients[reuseJwtIdUpdate].IncludeJwtId = true
		first, refresh := f.refresh(t, reuseJwtIdUpdate, refresh)
		second, refresh := f.refresh(t, reuseJwtIdUpdate, refresh)
		requireFreshJtis(t, jwtPayload(t, first), jwtPayload(t, second))

		f.clients[reuseJwtIdUpdate].IncludeJwtId = false
		third, _ := f.refresh(t, reuseJwtIdUpdate, refresh)
		requireNoJti(t, jwtPayload(t, third))
	})
}
