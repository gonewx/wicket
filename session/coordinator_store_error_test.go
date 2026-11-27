// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package session

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// coordinatorStubStore is a deterministic store stub: GetSession returns a
// fixed record (or a fixed error) so the coordinator's write branches are
// reachable without a backing store, and each write method fails on demand.
type coordinatorStubStore struct {
	rec              *Record
	getErr           error
	deleteSessionErr error
	updateSessionErr error
	touchSessionErr  error
}

func (s *coordinatorStubStore) GetSession(context.Context, string) (*Record, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.rec, nil
}

func (s *coordinatorStubStore) CreateSession(context.Context, *Record) error { return nil }

func (s *coordinatorStubStore) UpdateSession(context.Context, *Record) error {
	return s.updateSessionErr
}

func (s *coordinatorStubStore) DeleteSession(context.Context, string) error {
	return s.deleteSessionErr
}

func (s *coordinatorStubStore) GetSessionsBySubjectID(context.Context, string) ([]*Record, error) {
	return nil, nil
}

func (s *coordinatorStubStore) DeleteSessionsBySubjectID(context.Context, string) (int, error) {
	return 0, nil
}

func (s *coordinatorStubStore) AddClientID(context.Context, string, string) error { return nil }

func (s *coordinatorStubStore) RenewSession(context.Context, string, time.Time, time.Time) (*Record, error) {
	return nil, ErrSessionNotFound
}

func (s *coordinatorStubStore) TouchSession(context.Context, string, time.Time) error {
	return s.touchSessionErr
}

func (s *coordinatorStubStore) DeleteExpired(context.Context, time.Time) (int, error) {
	return 0, nil
}

// TestCoordinatorSurfacesStoreErrors pins the error-disposal contract of
// ValidateSession: an expired record is reported invalid without any write
// (the coordinator does not reclaim it, so a failing write method cannot
// matter), a sentinel from TouchSession means the session was deleted
// concurrently ("invalid" is still the right answer), any infrastructure
// error from TouchSession surfaces instead of being swallowed, and a live
// record is touched rather than written back through UpdateSession.
func TestCoordinatorSurfacesStoreErrors(t *testing.T) {
	t.Parallel()

	sentinel := ErrSessionNotFound
	infra := fmt.Errorf("store unavailable")

	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	clock := fixedTestClock{now: now}

	for name, tt := range map[string]struct {
		rec              *Record
		deleteSessionErr error
		updateSessionErr error
		touchSessionErr  error
		wantValid        bool
		wantErr          error
	}{
		"expired record is not reclaimed": {
			rec:              &Record{SessionID: "s1", Expires: now.Add(-time.Hour)},
			deleteSessionErr: infra,
			updateSessionErr: infra,
			touchSessionErr:  infra,
			wantValid:        false,
			wantErr:          nil,
		},
		"touch sentinel": {
			rec:             &Record{SessionID: "s1", Expires: now.Add(time.Hour)},
			touchSessionErr: sentinel,
			wantValid:       false,
			wantErr:         nil,
		},
		"touch infra error": {
			rec:             &Record{SessionID: "s1", Expires: now.Add(time.Hour)},
			touchSessionErr: infra,
			wantValid:       false,
			wantErr:         infra,
		},
		"live record is touched, not rewritten": {
			rec:              &Record{SessionID: "s1", Expires: now.Add(time.Hour)},
			updateSessionErr: infra,
			wantValid:        true,
			wantErr:          nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := &coordinatorStubStore{
				rec:              tt.rec,
				deleteSessionErr: tt.deleteSessionErr,
				updateSessionErr: tt.updateSessionErr,
				touchSessionErr:  tt.touchSessionErr,
			}
			coord := NewCoordinator(store, clock, true)

			valid, err := coord.ValidateSession(context.Background(), "s1")
			if valid != tt.wantValid {
				t.Fatalf("valid = %v, want %v", valid, tt.wantValid)
			}
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
