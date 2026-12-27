// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package keymgmttest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/wicket/internal/recordcheck"
	"github.com/gonewx/wicket/keymgmt"
)

// changingRecordStore passes every record it writes or returns to change.
type changingRecordStore struct {
	*fakeRecordStore
	change func(op string, rec *keymgmt.Record)
}

func (s *changingRecordStore) changed(op string, rec *keymgmt.Record) *keymgmt.Record {
	out := *rec
	s.change(op, &out)
	return &out
}

func (s *changingRecordStore) Create(ctx context.Context, rec *keymgmt.Record) error {
	written := s.changed("create", rec)
	err := s.fakeRecordStore.Create(ctx, written)
	rec.Version = written.Version
	return err
}

func (s *changingRecordStore) Update(ctx context.Context, rec *keymgmt.Record, expectedVersion uint64) error {
	written := s.changed("update", rec)
	err := s.fakeRecordStore.Update(ctx, written, expectedVersion)
	rec.Version = written.Version
	return err
}

func (s *changingRecordStore) Get(ctx context.Context, handle string) (*keymgmt.Record, error) {
	rec, err := s.fakeRecordStore.Get(ctx, handle)
	if err != nil {
		return nil, err
	}
	return s.changed("get", rec), nil
}

func (s *changingRecordStore) List(ctx context.Context) ([]*keymgmt.Record, error) {
	listed, err := s.fakeRecordStore.List(ctx)
	for i, rec := range listed {
		listed[i] = s.changed("list", rec)
	}
	return listed, err
}

// A field added to the record fails this test until the fixture sets it. The
// store assigns the version.
func TestRecordSetsEveryField(t *testing.T) {
	t.Parallel()

	if got := recordcheck.Unset(fullKeyRecord(), &keymgmt.Record{}); !slices.Equal(got, []string{"Version"}) {
		t.Errorf("unset fields of the record = %v, want the version only", got)
	}
	last := keyRecordUpdates()[3]
	if got := recordcheck.Unset(last, &keymgmt.Record{}); !slices.Equal(got, []string{"Version"}) {
		t.Errorf("unset fields of the last update = %v, want the version only", got)
	}
}

func TestEveryFieldLossIsCaught(t *testing.T) {
	t.Parallel()

	for _, field := range recordcheck.Fields(&keymgmt.Record{}) {
		for _, operation := range []string{"create", "update", "get", "list"} {
			if field == "Version" && (operation == "create" || operation == "update") {
				continue // the store assigns it
			}
			store := &changingRecordStore{newFakeRecordStore(), func(op string, rec *keymgmt.Record) {
				if op == operation {
					recordcheck.Reset(rec, field, &keymgmt.Record{})
				}
			}}
			if len(recordcheck.Failures(t, func(t testing.TB) { checkRecordRoundTrips(t, store) })) == 0 {
				t.Errorf("RecordRoundTrips accepts a store that loses %s in %s", field, operation)
			}
		}
	}
}

// An update that leaves a column out keeps the old value in it.
func TestUpdateThatKeepsAFieldIsCaught(t *testing.T) {
	t.Parallel()

	for _, field := range []string{"Phase", "Priority", "NotBefore", "NotAfter", "RetainUntil"} {
		store := newFakeRecordStore()
		keeping := &changingRecordStore{store, func(op string, rec *keymgmt.Record) {
			if op == "update" {
				recordcheck.Reset(rec, field, store.records[rec.Handle])
			}
		}}
		if len(recordcheck.Failures(t, func(t testing.TB) { checkRecordRoundTrips(t, keeping) })) == 0 {
			t.Errorf("RecordRoundTrips accepts a store that does not update %s", field)
		}
	}
}

// A zero time that comes back as another time, such as the epoch, would be a
// bound the key does not have.
func TestZeroTimeReadBackAsTheEpochIsCaught(t *testing.T) {
	t.Parallel()

	store := &changingRecordStore{newFakeRecordStore(), func(op string, rec *keymgmt.Record) {
		if op == "get" && rec.NotAfter.IsZero() {
			rec.NotAfter = time.Unix(0, 0)
		}
	}}
	if len(recordcheck.Failures(t, func(t testing.TB) { checkRecordRoundTrips(t, store) })) == 0 {
		t.Error("RecordRoundTrips accepts a store that turns no expiry into the epoch")
	}
}

// A database returns times in its own zone and precision, and may not tell
// empty material from none.
func TestStoreLikeADatabasePasses(t *testing.T) {
	t.Parallel()

	zone := time.FixedZone("database", -5*3600-1800)
	RunRecordStoreSuite(t, func() keymgmt.RecordStore {
		return &changingRecordStore{newFakeRecordStore(), func(op string, rec *keymgmt.Record) {
			if op != "get" && op != "list" {
				return
			}
			for _, at := range []*time.Time{&rec.CreatedAt, &rec.NotBefore, &rec.NotAfter, &rec.RetainUntil} {
				*at = at.Truncate(time.Microsecond).In(zone)
			}
			if rec.ProtectedPrivateMaterial == nil {
				rec.ProtectedPrivateMaterial = []byte{}
			}
		}}
	}, WithMay(true))
}
