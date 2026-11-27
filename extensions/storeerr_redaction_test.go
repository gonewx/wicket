// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package extensions

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket/claims"
	models_contexts "github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/test/storeerrecho"
)

// assertStoreErrRedacted checks a store failure returned by an extension:
// it unwraps to the echo error and its text carries neither the echo marker
// nor a secret.
func assertStoreErrRedacted(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil, want the redacted store failure")
	}
	if !errors.Is(err, storeerrecho.ErrEcho) {
		t.Fatalf("error %v does not unwrap to the echo store error", err)
	}
	if leaks := storeerrecho.Leaks(err.Error(), secrets...); len(leaks) > 0 {
		t.Fatalf("error carries %q: %v", leaks, err)
	}
}

// storeErrRedactionUserSession is a user session without a signed-in user.
type storeErrRedactionUserSession struct{ services.UserSession }

func (storeErrRedactionUserSession) GetUser() *claims.ClaimsPrincipal { return nil }

type storeErrRedactionClock struct{}

func (storeErrRedactionClock) Now() time.Time { return time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC) }

func TestStoreErrRedactionFindEnabledClientById(t *testing.T) {
	t.Parallel()

	const clientID = "client-id-secret-5e8"
	store := &storeerrecho.ClientStore{Fail: storeerrecho.All}

	_, err := FindEnabledClientById(context.Background(), store, clientID)

	assertStoreErrRedacted(t, err, clientID)
}

func TestStoreErrRedactionFindEnabledIdentityResourcesByScope(t *testing.T) {
	t.Parallel()

	const scope = "scope-secret-a3d"
	store := &storeerrecho.ResourceStore{Fail: storeerrecho.All}

	_, err := FindEnabledIdentityResourcesByScope(context.Background(), store, []string{scope})

	assertStoreErrRedacted(t, err, scope)
}

func TestStoreErrRedactionGetWicketSignoutFrameCallbackUrl(t *testing.T) {
	t.Parallel()

	const (
		subjectID = "subject-secret-61b"
		sessionID = "session-secret-0f4"
		clientID  = "client-secret-d29"
	)
	store := &storeerrecho.MessageStore[models_contexts.LogoutNotificationContext]{Fail: storeerrecho.All}

	_, err := GetWicketSignoutFrameCallbackUrl(context.Background(), storeErrRedactionUserSession{}, storeErrRedactionClock{}, nil, store, &messages.LogoutMessage{
		SubjectId: subjectID,
		SessionId: sessionID,
		ClientIds: []string{clientID},
	})

	if !store.Called("Write") {
		t.Fatal("Write was not called")
	}
	assertStoreErrRedacted(t, err, subjectID, sessionID, clientID)
}
