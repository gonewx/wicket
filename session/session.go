// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package session

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gonewx/wicket/internal/storeerr"
)

// touchInterval is how old Renewed has to be before ValidateSession stamps it
// again.
const touchInterval = time.Minute

// ErrSessionNotFound reports that a session lookup missed. It is this
// package's sentinel for "record absent", distinct from infrastructure errors.
var ErrSessionNotFound = errors.New("session: session not found")

type Record struct {
	SessionID   string
	SubjectID   string
	DisplayName string
	Created     time.Time
	Renewed     time.Time
	Expires     time.Time
	ClientIDs   []string
}

func (r *Record) IsExpired(now time.Time) bool {
	return !r.Expires.IsZero() && now.After(r.Expires)
}

func (r *Record) AddClientID(clientID string) bool {
	if slices.Contains(r.ClientIDs, clientID) {
		return false
	}
	r.ClientIDs = append(r.ClientIDs, clientID)
	return true
}

type Store interface {
	// GetSession returns the session record, or ErrSessionNotFound when it is
	// absent. An expired record is returned as stored: expiry judgement lives
	// in the core, and the read does not reclaim it.
	GetSession(ctx context.Context, sessionID string) (*Record, error)
	CreateSession(ctx context.Context, session *Record) error
	UpdateSession(ctx context.Context, session *Record) error
	DeleteSession(ctx context.Context, sessionID string) error
	// GetSessionsBySubjectID lists the subject's session records, expired ones
	// included: expiry judgement lives in the core, and the read does not
	// reclaim them.
	GetSessionsBySubjectID(ctx context.Context, subjectID string) ([]*Record, error)
	DeleteSessionsBySubjectID(ctx context.Context, subjectID string) (int, error)
	// AddClientID atomically appends a client id to the session record,
	// deduplicating within the store lock. A missing session is a no-op. It
	// does not judge expiry: callers judge it before writing.
	AddClientID(ctx context.Context, sessionID, clientID string) error
	// RenewSession atomically sets the session record's Renewed and Expires,
	// within the store lock or transaction, and leaves every other field
	// (SubjectID, DisplayName, Created, ClientIDs and the subject index) as
	// currently stored, so a client id appended concurrently by AddClientID is
	// not lost. It returns a copy of the renewed record, sharing no backing
	// array with the store. It does not judge expiry: an expired record is
	// renewed too. A missing session returns (nil, ErrSessionNotFound) and no
	// record is created.
	RenewSession(ctx context.Context, sessionID string, renewed, expires time.Time) (*Record, error)
	// TouchSession atomically sets the session record's Renewed, within the
	// store lock or transaction, and leaves every other field (SubjectID,
	// DisplayName, Created, Expires, ClientIDs and the subject index) as
	// currently stored, so a client id appended concurrently by AddClientID and
	// an Expires written concurrently by RenewSession are not lost. It does not
	// judge expiry (an expired record is touched too) and does not compare the
	// stored Renewed with renewed. A missing session returns ErrSessionNotFound
	// and no record is created. The core does not call it while Renewed is less
	// than a minute old, so it is no check that the session still exists.
	TouchSession(ctx context.Context, sessionID string, renewed time.Time) error
	// DeleteExpired removes sessions whose Expires is set and precedes cutoff,
	// returning how many were removed. It reclaims space only; expiry judgement
	// remains on the core side.
	DeleteExpired(ctx context.Context, cutoff time.Time) (int, error)
}

type Clock interface {
	Now() time.Time
}

type Coordinator struct {
	store   Store
	clock   Clock
	enabled bool
}

func NewCoordinator(store Store, clock Clock, enabled bool) *Coordinator {
	return &Coordinator{store: store, clock: clock, enabled: enabled}
}

// ValidateSession reports whether the session sessionID is valid: always while
// the coordinator is disabled, otherwise when its record exists and has not
// expired by the coordinator's clock, in which case its Renewed time, when it
// is a minute or more from now, is stamped through Store.TouchSession, which
// sets only Renewed and does not write the whole record back, so a client id
// or an Expires written concurrently on the same session is kept. An expired record is reported
// invalid and left in the store: the coordinator judges expiry but does not
// reclaim, so that a browser whose session cookie still names the expired
// session can continue it or have its grants revoked on the next sign-in.
// Expired records are reclaimed only by the host calling DeleteExpired.
func (c *Coordinator) ValidateSession(ctx context.Context, sessionID string) (bool, error) {
	if !c.enabled {
		return true, nil
	}

	if c.store == nil || c.clock == nil {
		return false, nil
	}

	rec, err := c.store.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return false, nil
		}
		return false, storeerr.Wrap("get session", err)
	}
	if rec == nil {
		return false, nil
	}

	now := c.clock.Now()
	if rec.IsExpired(now) {
		return false, nil
	}

	if now.Sub(rec.Renewed).Abs() < touchInterval {
		return true, nil
	}

	if err := c.store.TouchSession(ctx, sessionID, now); err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return false, nil
		}
		return false, storeerr.Wrap("touch session", err)
	}

	return true, nil
}
