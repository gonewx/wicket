// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package storagetest defines an executable conformance suite for the grant
// store port family declared in package storage. The suite pins the port
// contract in runnable form: an adapter proves compliance by passing every
// MUST-graded case, and a host verifies an adapter's credential before
// assembly.
//
// # Entry points
//
// One entry point exists per store family:
//
//	RunAuthorizationCodeStoreSuite
//	RunRefreshTokenStoreSuite
//	RunReferenceTokenStoreSuite
//	RunUserConsentStoreSuite
//	RunPersistedGrantStoreSuite
//	RunDeviceFlowStoreSuite
//	RunBackchannelAuthenticationRequestStoreSuite
//	RunClientRegistrationStoreSuite
//	RunPushedAuthorizationRequestStoreSuite
//
// Every entry takes a factory that must return a fresh empty store on each
// call; the suite calls the factory before every case so no state leaks
// between cases. The factory may open connections, run migrations, or set up
// fixtures as the adapter requires; the suite never inspects the backing
// medium.
//
// # Grading
//
// Cases are graded MUST or MAY following RFC 2119 usage. MUST cases run
// unconditionally; an adapter that skips or fails a MUST case cannot claim
// compliance. MAY cases cover enhanced behavior; they are skipped by default
// and enabled with WithMay(true).
//
// The round trip cases check that a store returns what it was given, after the
// first write and after an update. A field is checked by a MUST case when its
// loss loosens a decision or hides a token from a revocation: without the
// challenge a code is redeemed without a verifier, without the audiences a
// token is accepted by other API resources, without the claims a token bound
// to a key becomes a bearer token. The issuer of a claim is checked wherever
// claims are saved: with another issuer a claim of the host is dropped on
// refresh. The MAY case RemainingFieldsRoundTrip checks
// the fields whose loss only makes a request fail or changes what is displayed.
// An adapter should pass it, although it can claim compliance without it.
//
// The cases compare what a record means. Times are whole seconds and compared
// as instants, so precision and zone do not matter. Scopes, resources,
// audiences and claims have no order; the lists of a registered client and, in
// the MAY case ScopesAndTimesRoundTrip, the scopes of a consent keep theirs. A
// claim is its type, its value as JSON and its issuer. An empty list is the same as nil
// with one exception: an empty AuthorizedResourceGaps of a refresh token says
// that no resource is authorized, and nil that nothing is restricted. Neither
// may be read back as the other.
//
// The case ConcurrentUpdateSucceedsOnce repeats a race for at least 200 rounds.
// It finds only the races it provokes, more of them under the race detector: a
// pass does not prove that a store is free of one.
//
// # Removal and take semantics
//
// The suite pins the removal and take semantics declared on the ports.
// Every single-handle removal returns nil for a handle that does not exist,
// including one already removed, so concurrent duplicate revocations succeed;
// the subject/client batch removal of reference tokens likewise returns nil
// when nothing matches. Scoped removals by client, by session, by subject or
// by subject and client return the number of records removed, return (0, nil)
// when nothing matches, leave records outside the scope untouched, and treat
// an empty argument as matching nothing rather than selecting records whose
// field is empty. The subject of a record is what its model reports
// (Token.GrantSubjectId for a reference token, and for a CIBA request
// GrantSubjectId rather than its SubjectId field). Subjects and client ids are
// compared byte for byte, so values that differ in case or trailing spaces
// only are different; expired and consumed records are removed like any other,
// and a removed record is not created again by a later update. A MAY case
// checks that a code taken while its subject's codes are removed goes to only
// one of the two, and another that an update of a CIBA request does not bring
// back one removed at the same time; they find only the races they provoke.
// The suite does not check that a removal of refresh tokens by subject is
// serializable with concurrent writes for that subject, which the port asks
// for but which cannot be checked deterministically on every medium. The
// removal of a session's online refresh tokens follows the same rules and
// keeps every token whose AuthorizedScopes holds the exact element
// offline_access; a scope that only contains that text is not offline. The
// authorization code take is atomic: of concurrent takes of one handle,
// exactly one obtains the record and the others miss with ErrNotFound; the
// take does not judge expiry. The pushed authorization request take follows
// the same rule, a read of a pushed request does not consume it, and its
// reclamation removes only requests whose RetentionExpiration precedes the
// cutoff, keeping requests whose EntryExpiration alone has passed. Every
// pushed authorization key the suite uses comes from
// storage.PushedAuthorizationRequestKey.
//
// # Compliance credential
//
// SuiteVersion identifies the contract version this suite verifies. A
// compliant adapter exposes ConformsTo() string returning the suite version
// it was verified against; a host compares adapter.ConformsTo() to
// SuiteVersion at assembly time and refuses to assemble an adapter whose
// credential does not match. An adapter without the method carries no
// credential and must not be called compliant.
package storagetest
