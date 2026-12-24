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
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// partlyFailingClients fails for the client "down" and knows the others.
type partlyFailingClients struct {
	mapClientStore
	failing storeerrecho.ClientStore
}

func (s *partlyFailingClients) FindClientById(ctx context.Context, id string) (*storage_models.Client, error) {
	if id == "down" {
		return s.failing.FindClientById(ctx, id)
	}
	return s.mapClientStore.FindClientById(ctx, id)
}

// A client that cannot be read is skipped with a warning and does not stop
// the notification of the others; an unknown client is skipped silently.
func TestLogoutNotificationsWarnAboutAClientStoreFailure(t *testing.T) {
	t.Parallel()

	client := frontChannelClient("rp")
	client.BackChannelLogoutUri = "https://rp.wicket.test/bc"
	clientIds := []string{"unknown", "down", "rp"}
	notification := &contexts.LogoutNotificationContext{SubjectId: "bob", SessionId: "session-1", ClientIds: clientIds}

	for name, count := range map[string]func(*LogoutNotificationService) (int, error){
		"front channel": func(s *LogoutNotificationService) (int, error) {
			urls, err := s.GetFrontChannelLogoutNotificationsUrls(context.Background(), notification)
			return len(urls), err
		},
		"back channel": func(s *LogoutNotificationService) (int, error) {
			requests, err := s.GetBackchannelLogoutNotifications(context.Background(), notification)
			return len(requests), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clock := fixedClock{}
			sessions := sessionpkg.NewMemoryStore(clock)
			require.NoError(t, sessions.CreateSession(context.Background(), &sessionpkg.Record{
				SessionID: "session-1", SubjectID: "bob", Created: clock.Now(), Renewed: clock.Now(),
				Expires: clock.Now().Add(time.Hour), ClientIDs: clientIds,
			}))
			clients := &partlyFailingClients{
				mapClientStore: mapClientStore{"rp": client},
				failing:        storeerrecho.ClientStore{Fail: storeerrecho.All},
			}
			logs := &bytes.Buffer{}
			service := NewLogoutNotificationService(clients, staticIssuerName("https://wicket.test"), sessions, clock, deliveringOptions(), debugLogger(logs))

			notified, err := count(service)

			require.NoError(t, err)
			require.Equal(t, 1, notified)
			require.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("level=WARN")), logs.String())
			require.Contains(t, logs.String(), "clientId=down")
			require.Contains(t, logs.String(), "errorType="+echoErrorType)
		})
	}
}
