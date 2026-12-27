// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	sessionpkg "github.com/gonewx/wicket/session"
)

// clientWriteStore records the clients written to it and can fail the writes.
type clientWriteStore struct {
	sessionpkg.Store
	written []string
	err     error
}

func (s *clientWriteStore) AddClientID(ctx context.Context, sessionID, clientID string) error {
	s.written = append(s.written, clientID)
	if s.err != nil {
		return s.err
	}
	return s.Store.AddClientID(ctx, sessionID, clientID)
}

// watchClientWrites puts a clientWriteStore in front of the store of us.
func watchClientWrites(us *UserSession) *clientWriteStore {
	store := &clientWriteStore{Store: us.store}
	us.store = store
	return store
}

// The former session of these fixtures holds client-a.
func TestUserSessionDoesNotWriteARecordedClientAgain(t *testing.T) {
	signIn := func(t *testing.T, us *UserSession) {
		t.Helper()
		_, err := us.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
		require.NoError(t, err)
	}
	restore := func(_ *testing.T, us *UserSession) { us.user = principalWithSubject("alice") }
	for name, tc := range map[string]struct {
		expired bool
		adopt   func(*testing.T, *UserSession)
	}{
		"restored":                        {adopt: restore},
		"continued by a sign-in":          {adopt: signIn},
		"renewed within the retention":    {expired: true, adopt: restore},
		"expired, continued by a sign-in": {expired: true, adopt: signIn},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevocationFixture(t, revocationSetup{})
			if tc.expired {
				f.expireFormerSession(t)
			}
			store := watchClientWrites(f.session)
			tc.adopt(t, f.session)

			require.NoError(t, f.session.AddClientId(context.Background(), "client-a"))

			require.Empty(t, store.written, "the record holds the client already")
			require.Equal(t, formerSessionId, f.session.GetSessionId())
			clients, err := f.session.GetClientList()
			require.NoError(t, err)
			require.Equal(t, []string{"client-a"}, clients)

			require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))
			require.Equal(t, []string{"client-b"}, store.written, "a client the record does not hold is written")
		})
	}
}

// These cases also held while every client was written; they keep the list in
// memory, which holds clients the store does not, from replacing the record.
func TestUserSessionRepeatsAFailedClientWrite(t *testing.T) {
	f := newRestoreFixture(t, true)
	f.session.user = principalWithSubject("alice")
	store := watchClientWrites(f.session)
	store.err = &sessionNamingError{sessionId: "seed-session"}
	require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))

	store.err = nil
	require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))

	record, err := f.store.GetSession(context.Background(), "seed-session")
	require.NoError(t, err)
	require.Equal(t, []string{"client-a", "client-b"}, record.ClientIDs, "the second call writes the client the first could not")
}

func TestUserSessionWritesAClientKeptWhileTheStoreFailed(t *testing.T) {
	f := newRestoreFixture(t, true)
	f.session.user = principalWithSubject("alice")
	store := watchClientWrites(f.session)
	f.store.err = &sessionNamingError{sessionId: "seed-session"}
	require.NoError(t, f.session.AddClientId(context.Background(), "client-a"))
	require.NoError(t, f.session.AddClientId(context.Background(), "client-b"))
	require.Empty(t, store.written)

	f.store.err = nil
	require.Equal(t, "seed-session", f.session.GetSessionId())

	require.Equal(t, []string{"client-b"}, store.written, "only the client the record does not hold is written")
	record, err := f.store.GetSession(context.Background(), "seed-session")
	require.NoError(t, err)
	require.Equal(t, []string{"client-a", "client-b"}, record.ClientIDs)
}

func TestUserSessionRecordsTheClientForANewSession(t *testing.T) {
	f := newRestoreFixture(t, true)
	f.session.user = principalWithSubject("alice")
	require.NoError(t, f.session.AddClientId(context.Background(), "client-a"))

	require.NoError(t, f.session.RemoveSessionIdCookie())
	created, err := f.session.CreateSessionId(context.Background(), principalWithSubject("alice"), nil)
	require.NoError(t, err)
	require.NotEqual(t, "seed-session", created)
	require.NoError(t, f.session.AddClientId(context.Background(), "client-a"))

	record, err := f.store.GetSession(context.Background(), created)
	require.NoError(t, err)
	require.Equal(t, []string{"client-a"}, record.ClientIDs, "the new session holds the client of the ended one")
}
