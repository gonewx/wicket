// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/models/contexts"
	sessionpkg "github.com/gonewx/wicket/session"
)

// A front-channel logout address holds the session id. The log counts the
// addresses and holds neither them nor the id.
func TestLogoutNotificationsLogOnlyCountsAddresses(t *testing.T) {
	t.Parallel()

	const sessionId = "0123456789abcdef0123456789abcdef"
	client := frontChannelClient("rp")
	client.FrontChannelLogoutSessionRequired = true
	client.BackChannelLogoutUri = "https://rp.wicket.test/bc"
	clientIds := []string{"rp"}
	notification := &contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: sessionId, ClientIds: clientIds}
	clock := fixedClock{}
	sessions := sessionpkg.NewMemoryStore(clock)
	require.NoError(t, sessions.CreateSession(context.Background(), &sessionpkg.Record{
		SessionID: sessionId, SubjectID: "bob", Created: clock.Now(), Renewed: clock.Now(),
		Expires: clock.Now().Add(time.Hour), ClientIDs: clientIds,
	}))
	logs := &bytes.Buffer{}
	service := NewLogoutNotificationService(mapClientStore{"rp": client}, staticIssuerName("https://wicket.test"), sessions, clock, deliveringOptions(), debugLogger(logs))

	urls, err := service.GetFrontChannelLogoutNotificationsUrls(context.Background(), notification)
	require.NoError(t, err)
	require.Len(t, urls, 1)
	require.Contains(t, urls[0], sessionId)
	requests, err := service.GetBackchannelLogoutNotifications(context.Background(), notification)
	require.NoError(t, err)
	require.Len(t, requests, 1)

	require.Contains(t, logs.String(), "msg=\"Client front-channel logout URLs\" count=1")
	require.Contains(t, logs.String(), "msg=\"Client back-channel logout URLs\" count=1")
	require.NotContains(t, logs.String(), sessionId)
	require.NotContains(t, logs.String(), "rp.wicket.test")
}
