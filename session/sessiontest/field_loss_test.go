// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package sessiontest

import (
	"context"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/recordcheck"
	"github.com/gonewx/wicket/session"
)

// changingSessionStore passes every record it writes or returns to change.
type changingSessionStore struct {
	*fakeSessionStore
	change func(op string, rec *session.Record)
}

func (s *changingSessionStore) changed(op string, rec *session.Record) *session.Record {
	out := *rec
	s.change(op, &out)
	return &out
}

func (s *changingSessionStore) CreateSession(ctx context.Context, rec *session.Record) error {
	return s.fakeSessionStore.CreateSession(ctx, s.changed("create", rec))
}

func (s *changingSessionStore) UpdateSession(ctx context.Context, rec *session.Record) error {
	return s.fakeSessionStore.UpdateSession(ctx, s.changed("update", rec))
}

func (s *changingSessionStore) GetSession(ctx context.Context, sessionID string) (*session.Record, error) {
	rec, err := s.fakeSessionStore.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	return s.changed("get", rec), nil
}

func (s *changingSessionStore) GetSessionsBySubjectID(ctx context.Context, subjectID string) ([]*session.Record, error) {
	listed, err := s.fakeSessionStore.GetSessionsBySubjectID(ctx, subjectID)
	for i, rec := range listed {
		listed[i] = s.changed("list", rec)
	}
	return listed, err
}

// A field added to the record fails this test until the fixtures set it.
func TestRecordsSetEveryField(t *testing.T) {
	t.Parallel()

	for name, rec := range map[string]*session.Record{"created": fullSessionRecord(), "updated": changedSessionRecord()} {
		for _, field := range recordcheck.Unset(rec, &session.Record{}) {
			t.Errorf("the %s record does not set %s", name, field)
		}
	}
}

func TestEveryFieldLossIsCaught(t *testing.T) {
	t.Parallel()

	for _, field := range recordcheck.Fields(&session.Record{}) {
		for _, operation := range []string{"create", "update", "get", "list"} {
			store := &changingSessionStore{newFakeSessionStore(), func(op string, rec *session.Record) {
				if op == operation {
					recordcheck.Reset(rec, field, &session.Record{})
				}
			}}
			if len(recordcheck.Failures(t, func(t testing.TB) { checkRecordRoundTrips(t, store) })) == 0 {
				t.Errorf("RecordRoundTrips accepts a store that loses %s in %s", field, operation)
			}
		}
	}
}

// A database returns times in its own zone and precision, and may not tell an
// empty list from none.
func TestStoreLikeADatabasePasses(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("database", -5*3600-1800)
	RunSessionStoreSuite(t, func() session.Store {
		return &changingSessionStore{newFakeSessionStore(), func(op string, rec *session.Record) {
			if op != "get" && op != "list" {
				return
			}
			for _, at := range []*time.Time{&rec.Created, &rec.Renewed, &rec.Expires} {
				if !at.IsZero() {
					*at = at.Truncate(time.Microsecond).In(zone)
				}
			}
			if rec.ClientIDs == nil {
				rec.ClientIDs = []string{}
			}
		}}
	}, WithMay(true))
}
