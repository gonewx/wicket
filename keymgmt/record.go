// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package keymgmt provides autonomous signing key material management: a
// four-phase key lifecycle, idempotent rotation, a single signing-selection
// rule, and JWKS-facing validation material. It is inert unless enabled, in
// which case it becomes the exclusive source of signing credentials while host
// validation stores continue to aggregate into JWKS output.
package keymgmt

import (
	"context"
	"errors"
	"time"
)

// Phase is a key's lifecycle position. The four phases below are the complete
// state set; "deactivation" and "expiry" are events that drive the active ->
// retained transition, not phases of their own.
type Phase string

const (
	// PhaseCandidate is a key that has been created and published to JWKS but is
	// not yet eligible to sign; it warms up until its NotBefore and the
	// pre-publish window are satisfied, or until no other key can sign.
	PhaseCandidate Phase = "candidate"
	// PhaseActive is a key eligible to sign until its NotAfter.
	PhaseActive Phase = "active"
	// PhaseRetained is a key that no longer signs but whose public material stays
	// published so already-issued tokens remain verifiable.
	PhaseRetained Phase = "retained"
	// PhaseRetired is a key that neither signs nor appears in JWKS.
	PhaseRetired Phase = "retired"
)

// PurposeTokenSigning is the first-phase key purpose: signing issued tokens.
const PurposeTokenSigning = "token_signing"

// Record is one key's persisted state: identity, material, algorithm, lifecycle
// window and concurrency marker. Public material is stored in the clear; private
// material is stored protected.
type Record struct {
	// Handle is the internal stable identifier used for audit, cache and storage
	// lookup. It is distinct from the public JWKS key id.
	Handle string
	// PublicID is the public JWKS kid used to match a token header to a key.
	PublicID string
	// Purpose constrains what the key may be used for.
	Purpose string
	// Algorithm is the JWA algorithm identifier the key signs or verifies with.
	Algorithm string
	// Phase is the current lifecycle position.
	Phase Phase
	// Priority orders the keys that may sign; larger wins. It does not make a
	// key sign before it was published for the activation lead time.
	Priority int
	// CreatedAt is when the record was first created. A key is published long
	// enough once the activation lead time has passed since then. Until that, an
	// active record a host writes itself does not sign while an older usable key
	// can. To switch at once, move the older records into the retained phase, or
	// into the retired phase when their keys have leaked.
	CreatedAt time.Time
	// NotBefore is one of the two times a candidate must reach before it is
	// ripe to sign; the other is its creation plus the activation lead time.
	// Zero means no such bound. It does not restrict an active record.
	NotBefore time.Time
	// NotAfter is when the key stops signing. Zero, which only a host writes,
	// means the key does not expire: it stays active, is not rotated and counts
	// towards the limit on the number of keys until the host changes it.
	NotAfter time.Time
	// RetainUntil is when a retained key retires; zero means unset until it is
	// computed at the moment the key enters the retained phase.
	RetainUntil time.Time
	// PublicMaterial is the PKIX-encoded public key.
	PublicMaterial []byte
	// ProtectedPrivateMaterial is the protected PKCS#8-encoded private key.
	ProtectedPrivateMaterial []byte
	// Format tags the protection scheme of ProtectedPrivateMaterial. It is
	// independent of Version and lets a later protection scheme coexist with
	// records written under an earlier one.
	Format string
	// Version is the storage optimistic-concurrency marker; it increments on
	// every write. It is independent of the protection format tag in Format.
	Version uint64
}

// Clock is an injectable time source. All lifecycle decisions read it rather
// than the wall clock so behaviour is deterministic under test.
type Clock interface {
	Now() time.Time
}

// Entropy is an injectable random source used for key generation. It matches
// the standard io.Reader shape so crypto/rand.Reader satisfies it directly.
type Entropy interface {
	Read(p []byte) (n int, err error)
}

// RecordStore persists key records with an optimistic-concurrency marker so
// concurrent instances can rotate without producing duplicate keys. Key
// retirement is driven by the manager's core-side reconciliation, so the store
// carries no reclamation method.
//
// The manager reads and writes records in a goroutine that serves all requests:
// the context carries a deadline but none of the values of a request, such as a
// tenant or a transaction, and the store must not depend on them. The store
// must return when the context ends; while a call hangs, no refresh can start.
// List should read from the primary, because a lagging replica delays rotation
// and can make instances create keys twice.
//
// A record may be deleted only once it is retired, and not before every
// instance has read it in that phase. The public key of a record in any other
// phase is still needed to verify tokens.
type RecordStore interface {
	// List returns independent copies of all records.
	List(ctx context.Context) ([]*Record, error)
	// Get returns an independent copy of the record with the given handle, or
	// ErrRecordNotFound.
	Get(ctx context.Context, handle string) (*Record, error)
	// Create inserts a new record. It fails with ErrDuplicateKey if the handle or
	// a non-retired public id already exists.
	Create(ctx context.Context, record *Record) error
	// Update writes record only when expectedVersion matches the stored version,
	// then increments the stored version. A mismatch returns ErrVersionConflict.
	Update(ctx context.Context, record *Record, expectedVersion uint64) error
	// Delete removes the record with the given handle.
	Delete(ctx context.Context, handle string) error
}

var (
	// ErrRecordNotFound is returned when a lookup misses.
	ErrRecordNotFound = errors.New("keymgmt: key record not found")
	// ErrDuplicateKey is returned when a create collides on handle or public id.
	ErrDuplicateKey = errors.New("keymgmt: duplicate key record")
	// ErrVersionConflict is returned when an optimistic-concurrency update loses.
	ErrVersionConflict = errors.New("keymgmt: key record version conflict")
	// ErrNoSigningKey is returned when no active key can sign.
	ErrNoSigningKey = errors.New("keymgmt: no signing key available")
	// ErrAlgorithmUnavailable is returned when the requested algorithm has no
	// usable active key.
	ErrAlgorithmUnavailable = errors.New("keymgmt: no signing key for requested algorithm")
	// ErrConfiguration is returned when the manager configuration is invalid.
	ErrConfiguration = errors.New("keymgmt: invalid key management configuration")
	// ErrProtectorUnavailable is returned when private material cannot be
	// protected and recovered, so no key may be created.
	ErrProtectorUnavailable = errors.New("keymgmt: key protector unavailable")
	// ErrProtectionReversible is returned by CheckProtection for a provider that
	// only encodes, so that anyone who reads the store can read private keys.
	ErrProtectionReversible = errors.New("keymgmt: the data protection provider only encodes")
	// ErrClosed is returned by a manager after Close.
	ErrClosed = errors.New("keymgmt: key manager closed")
)

// validateWindow enforces the field-order invariant on the non-zero bounds of a
// record: NotBefore <= NotAfter <= RetainUntil. A zero bound is unconstrained.
func validateWindow(r *Record) error {
	if !r.NotBefore.IsZero() && !r.NotAfter.IsZero() && r.NotAfter.Before(r.NotBefore) {
		return ErrConfiguration
	}
	if !r.NotAfter.IsZero() && !r.RetainUntil.IsZero() && r.RetainUntil.Before(r.NotAfter) {
		return ErrConfiguration
	}
	if !r.NotBefore.IsZero() && !r.RetainUntil.IsZero() && r.RetainUntil.Before(r.NotBefore) {
		return ErrConfiguration
	}
	return nil
}

// expired reports whether the key is past its NotAfter. No skew is applied: an
// expired key is never signed with.
func (r *Record) expired(now time.Time) bool {
	return !r.NotAfter.IsZero() && !now.Before(r.NotAfter)
}

// withinPublishWindow reports whether the key should appear in JWKS at now. A
// candidate publishes from creation, so verifier caches can resolve its kid
// before it signs. An active or retained key publishes whatever its NotBefore,
// because an instance whose clock is ahead may have signed with it already. A
// retained key stays skew longer than its RetainUntil.
func (r *Record) withinPublishWindow(now time.Time, skew time.Duration) bool {
	switch r.Phase {
	case PhaseCandidate, PhaseActive:
		return true
	case PhaseRetained:
		return r.RetainUntil.IsZero() || now.Before(r.RetainUntil.Add(skew))
	}
	return false
}

func copyRecord(r *Record) *Record {
	if r == nil {
		return nil
	}
	clone := *r
	clone.PublicMaterial = append([]byte(nil), r.PublicMaterial...)
	clone.ProtectedPrivateMaterial = append([]byte(nil), r.ProtectedPrivateMaterial...)
	return &clone
}
