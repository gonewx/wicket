// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package storage defines the persistence ports the server consumes. The port
// family serves a single issuer: one server instance owns one set of stores,
// and no port method carries a tenant or issuer dimension. A deployment that
// needs multiple issuers runs one server instance (and one storage set) per
// issuer. Introducing a multi-issuer dimension in the storage layer would be a
// public interface change.
//
// Every port method takes a context as its first parameter. The caller's
// cancellation and deadline propagate to the adapter; an adapter must not
// fabricate its own context.Background() or override the caller's timeout.
// Read methods report a missing record with a sentinel error (ErrNotFound for
// this package's port family) and never with a nil record and nil error, so a
// host can distinguish "record absent" from "infrastructure failure". List
// methods return an empty slice, not the sentinel.
//
// Stores never judge expiry: a read returns the record whether or not it is
// expired, and adapters must not filter on their own clock (for example by
// appending an expires_at comparison to a query). Expiry is judged on the core
// side. Data with a lifecycle exposes a caller-driven one-shot reclamation
// method, RemoveExpired, which returns how many records were removed; it
// reclaims space only and carries no correctness responsibility. Ports whose
// data has no server-side lifecycle (message stores, configuration data, key
// records) carry no reclamation method.
//
// Removal and take semantics. A single-handle removal (RemoveAuthorizationCode,
// RemoveRefreshToken, RemoveReferenceToken, RemoveUserConsent,
// PersistedGrantStore.Remove, DeviceFlowStore.RemoveByDeviceCode,
// RemoveBackchannelAuthenticationRequest) is idempotent: removing a handle that
// does not exist returns nil, so concurrent duplicate revocations do not
// surface as failures. Scoped removals (the ...ByClient, ...BySession,
// ...BySubject and ...BySubjectAndClient methods) return how many records were
// removed; removing zero records is not an error and returns (0, nil). An
// empty scope argument matches no record and returns (0, nil); it never
// selects the records whose field is empty. An adapter without transactions
// may complete a scoped removal partially, but must then return a non-nil
// error and the number of records it knows it removed. Adapters must persist
// client_id, the session identifier and the subject identifier as visible,
// indexable fields so scoped removals do not scan opaque payloads.
//
// Removal by subject. The subject of a record is what the record's model
// reports: AuthorizationCode.SubjectId, DeviceCode.SubjectId,
// RefreshToken.SubjectId, Token.GrantSubjectId for a reference token (not
// Token.SubjectId, which is empty for a token with several sub claims),
// BackchannelAuthenticationRequest.GrantSubjectId (not its SubjectId field,
// which usually holds the login hint) and Consent.SubjectId. Subjects and
// client ids are compared byte for byte: an adapter must not ignore case or
// trailing spaces, match prefixes or interpret wildcards. A record without a
// subject is never selected. Whether a record has expired, is marked consumed
// or belongs to a session does not matter. A nil error means that every
// matching record written before the call started is gone; a record written
// while the call runs may remain. The removals may be repeated and may run
// concurrently. A removed record stays removed: a take or an update of it
// fails with ErrNotFound and does not create it again, and of a take and a
// concurrent removal by subject only one obtains the record.
//
// Consumable records (authorization codes) are redeemed
// with an atomic take: of any number of concurrent takes of one handle,
// exactly one returns the record and the rest miss with ErrNotFound. Pushed
// authorization requests are consumable the same way, through
// PushedAuthorizationRequestStore.TakePushedAuthorizationRequest.
package storage

import (
	"context"
	"errors"
	"net/url"
	"time"

	core_models "github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

// ErrNotFound reports that a single-record read missed. It is the port family's
// sentinel for "record absent", distinct from any infrastructure error.
var ErrNotFound = errors.New("storage: record not found")

// ErrDuplicateHandle reports that an insert-only write collided with an
// existing handle. Insert-only stores never overwrite; a collision means the
// caller's generated handle is not unique, which the caller must treat as an
// infrastructure defect, not a protocol event.
var ErrDuplicateHandle = errors.New("storage: duplicate handle")

// ErrVersionConflict reports that an optimistic-concurrency update carried an
// expected version that does not match the stored version. The caller must
// reload the record and decide whether to retry or fail; a store never
// resolves the conflict itself.
var ErrVersionConflict = errors.New("storage: version conflict")

// ErrInvalidClientConfiguration reports that a client record was found but its
// configuration failed the runtime configuration validation (including a
// configuration that relies on a feature the assembly does not enable). Read
// paths treat it like an absent client: the client cannot be used, and the
// failure is not an infrastructure error.
var ErrInvalidClientConfiguration = errors.New("storage: invalid client configuration")

// MessageStore persists an opaque message value by generated handle. Message
// data is either self-contained in a protected payload or held by the client,
// so the store keeps no server-side lifecycle and carries no reclamation
// method. A Write that returns a nil error must return a non-empty handle;
// callers treat an empty handle as a contract violation.
type MessageStore[T any] interface {
	Write(ctx context.Context, message *messages.Message[*T]) (string, error)
	Read(ctx context.Context, handle string) (*messages.Message[*T], error)
}

// AuthorizationParametersMessageStore persists authorize parameters across
// redirects. Message data is either self-contained in a protected payload or
// held by the client, so the store keeps no server-side lifecycle and carries
// no reclamation method.
//
// Read returns ErrNotFound or a nil message for a handle that is unknown,
// expired or cannot be decoded: the handle comes from the browser, and the
// request then ends on the error page. Any other error counts as a failure of
// the store and is answered with a server error, after which the same address
// can be tried again.
type AuthorizationParametersMessageStore interface {
	Write(ctx context.Context, message *messages.Message[url.Values]) (string, error)
	Read(ctx context.Context, handle string) (*messages.Message[url.Values], error)
	Delete(ctx context.Context, handle string) error
}

// ClientStore loads clients by identifier. Client records are configuration
// data without a lifecycle, so the store carries no reclamation method.
type ClientStore interface {
	FindClientById(ctx context.Context, clientId string) (*models.Client, error)
}

// ClientRegistrationStore keeps registered clients and serves them to the
// read path from the same data: FindClientById returns the client of a
// registered record. A host that injects it implements ClientOriginLookup on
// the same value, so CORS decisions read the same records.
//
// The record of a client is keyed by Client.ClientId. An adapter persists the
// client as the opaque bytes of EncodeClient and restores it with
// DecodeClient, next to the visible fields of the record (client id,
// revision, registration access token digest, registration time).
//
// Registration is insert-only: a client id that is registered, or that was
// registered and removed, fails with ErrDuplicateHandle and leaves the stored
// data unchanged. Removal leaves a tombstone, so a removed client id is never
// registered again; reads, updates and removals of a removed client id report
// ErrNotFound.
//
// The store assigns revisions. A registration commits revision 1; an update
// or removal carries the revision the caller read and fails with
// ErrVersionConflict, leaving the record unchanged, when it does not match the
// stored one; a successful update commits the expected revision plus one.
// Write methods return the committed revision and ignore the Revision of the
// record passed in. The caller resolves a conflict by reloading the record.
//
// Registered clients have no server-side lifecycle, so the store carries no
// reclamation method. It offers no lookup by registration access token digest
// and no unfiltered enumeration.
type ClientRegistrationStore interface {
	ClientStore
	// RegisterClient stores a new registration and returns its revision, 1.
	RegisterClient(ctx context.Context, registration *models.ClientRegistration) (int, error)
	// FindClientRegistration returns the registration of a client id, or
	// ErrNotFound.
	FindClientRegistration(ctx context.Context, clientId string) (*models.ClientRegistration, error)
	// UpdateClientRegistration replaces the registration of
	// registration.Client.ClientId when its stored revision equals
	// expectedRevision, and returns the committed revision.
	UpdateClientRegistration(ctx context.Context, registration *models.ClientRegistration, expectedRevision int) (int, error)
	// RemoveClientRegistration removes the registration of a client id when
	// its stored revision equals expectedRevision, and leaves a tombstone.
	RemoveClientRegistration(ctx context.Context, clientId string, expectedRevision int) error
}

// ResourceStore loads API and identity resources by current caller criteria.
// Resource records are configuration data without a lifecycle, so the store
// carries no reclamation method.
type ResourceStore interface {
	GetAllEnabledResources(ctx context.Context) (*models.Resources, error)
	FindResourcesByScope(ctx context.Context, scopes []string) (*models.Resources, error)
	// FindApiResourcesByName returns the API resources with the given names,
	// disabled ones included; the caller checks Enabled. A store that leaves
	// disabled API resources out makes introspection accept the tokens issued
	// to a disabled one with RequireResourceGap for others that share a scope.
	FindApiResourcesByName(ctx context.Context, names []string) ([]*models.ApiResource, error)
	FindApiScopesByName(ctx context.Context, names []string) ([]*models.ApiScope, error)
	FindIdentityResourcesByScope(ctx context.Context, scopes []string) ([]*models.IdentityResource, error)
}

// PersistedGrantStore stores grants keyed by persisted grant key and filters.
type PersistedGrantStore interface {
	// Store writes a grant under its Key. The write is an upsert: storing a
	// grant whose Key already exists replaces the stored record, because the
	// key is a caller-chosen natural key whose data evolves over the grant's
	// lifecycle.
	Store(ctx context.Context, grant *models.PersistedGrant) error
	Get(ctx context.Context, key string) (*models.PersistedGrant, error)
	GetAll(ctx context.Context, filter *PersistedGrantFilter) ([]*models.PersistedGrant, error)
	// Remove deletes the grant stored under key. Removing a key that does not
	// exist returns nil.
	Remove(ctx context.Context, key string) error
	// RemoveAll deletes every grant that meets all conditions filter sets, and
	// no other. A field left empty is no condition: it must not be matched
	// against grants whose own field is empty. SubjectId, ClientId, SessionId
	// and Type are equal to the grant's field, ClientIds and Types contain it.
	// Values are compared byte for byte: an adapter must not ignore case or
	// trailing spaces, match prefixes or interpret wildcards. Whether a grant
	// has expired does not matter. A filter that matches no grant removes
	// nothing and returns nil.
	RemoveAll(ctx context.Context, filter *PersistedGrantFilter) error
	// RemoveExpired removes grants whose Expiration is set and precedes cutoff,
	// returning how many were removed. It reclaims space only; expiry judgement
	// remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// DeviceFlowStore stores device-flow records by device and user codes.
type DeviceFlowStore interface {
	// StoreDeviceAuthorization writes a record under the caller-supplied
	// device and user codes. The write is insert-only: either code already
	// being present fails with ErrDuplicateHandle and the stored records are
	// left unchanged. The stored record carries version 1, and the caller's
	// data.Version is written back with the same value.
	StoreDeviceAuthorization(ctx context.Context, deviceCode string, userCode string, data *models.DeviceCode) error
	FindByUserCode(ctx context.Context, userCode string) (*models.DeviceCode, error)
	FindByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error)
	// UpdateByUserCode replaces the record stored under userCode for a state
	// migration (for example recording the user's decision) under an
	// optimistic concurrency check: the update succeeds only when the stored
	// version equals expectedVersion, and the new stored record carries
	// version expectedVersion+1, written back to the caller's data.Version;
	// both FindByUserCode and FindByDeviceCode then return the new record. A
	// mismatch fails with ErrVersionConflict and the stored record is left
	// unchanged. A user code that does not exist fails with ErrNotFound and
	// no record is created.
	UpdateByUserCode(ctx context.Context, userCode string, data *models.DeviceCode, expectedVersion int) error
	// TakeByDeviceCode atomically removes the record stored under deviceCode,
	// together with its user code, and returns it. A miss returns (nil,
	// ErrNotFound). Of any number of concurrent takes of the same device
	// code, exactly one succeeds; every other caller observes ErrNotFound.
	// After a take both FindByDeviceCode and FindByUserCode miss with
	// ErrNotFound. The store does not judge expiry: an expired record is
	// taken like any other. Redemption must use this method instead of a
	// Find followed by a Remove. The caller's cancellation and deadline
	// propagate to the adapter as for every other method.
	TakeByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error)
	// RemoveByDeviceCode deletes the record stored under deviceCode together
	// with its user code. Removing a device code that does not exist returns
	// nil.
	RemoveByDeviceCode(ctx context.Context, deviceCode string) error
	// RemoveDeviceCodesBySession deletes every device-flow record whose
	// SessionId equals sessionId and returns how many were removed. The count
	// is in authorization records: one record carries both its device code
	// and its user code and counts once. A session written when the flow is
	// approved (through UpdateByUserCode) matches the same way as one present
	// at StoreDeviceAuthorization. A removed record misses with ErrNotFound
	// through both FindByDeviceCode and FindByUserCode. Zero matches return
	// (0, nil); an empty sessionId matches nothing (records without a session
	// are never selected). An adapter without transactions may complete
	// partially but must then return an error. Context semantics are those of
	// every other method.
	RemoveDeviceCodesBySession(ctx context.Context, sessionId string) (int, error)
	// RemoveDeviceCodesBySubject deletes every device-flow record whose
	// SubjectId() equals subjectId, for every client, and returns how many
	// were removed, counted as RemoveDeviceCodesBySession counts them. The
	// subject is usually written when the flow is approved (through
	// UpdateByUserCode), so an adapter must update its subject field then. A
	// removed record misses with ErrNotFound through both FindByDeviceCode
	// and FindByUserCode. Zero matches return (0, nil); an empty subjectId
	// matches nothing (records nobody has approved are never selected).
	RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error)
	// RemoveDeviceCodesBySubjectAndClient is RemoveDeviceCodesBySubject
	// limited to the records whose ClientId equals clientId. If either
	// argument is empty, nothing matches.
	RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error)
	// RemoveExpired removes device-flow records whose creation time plus
	// lifetime precedes cutoff, returning how many were removed. It reclaims
	// space only; expiry judgement remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// BackchannelAuthenticationRequestStore stores CIBA request state by opaque auth_req_id.
type BackchannelAuthenticationRequestStore interface {
	// StoreBackchannelAuthenticationRequest writes a record under the
	// caller-supplied request id. The write is insert-only: a request id that
	// already exists fails with ErrDuplicateHandle and the stored record is
	// left unchanged. The stored record carries version 1, and the caller's
	// data.Version is written back with the same value.
	StoreBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest) error
	FindBackchannelAuthenticationRequest(ctx context.Context, requestID string) (*models.BackchannelAuthenticationRequest, error)
	// UpdateBackchannelAuthenticationRequest replaces the record stored under
	// requestID for a state migration (for example recording the user's
	// decision, a poll, or marking the request consumed) under an optimistic
	// concurrency check: the update succeeds only when the stored version
	// equals expectedVersion, and the new stored record carries version
	// expectedVersion+1, written back to the caller's data.Version;
	// FindBackchannelAuthenticationRequest then returns the new record. A
	// mismatch fails with ErrVersionConflict and the stored record is left
	// unchanged. A request id that does not exist fails with ErrNotFound and
	// no record is created.
	//
	// Hosts approve and deny requests through
	// services.BackchannelAuthenticationDecisionService, which writes the
	// decision, resolves version conflicts and notifies ping clients. A host
	// recording an approval or denial directly must write with the Version it
	// read, and notify a ping client itself. Polls of a pending request
	// advance the version too, so a host that receives ErrVersionConflict
	// reloads the record and decides again: a request still pending is written
	// again with the reloaded version, any other state means the request has
	// already been settled.
	UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest, expectedVersion int) error
	// RemoveBackchannelAuthenticationRequest deletes the request stored under
	// requestID. Removing a request id that does not exist returns nil.
	RemoveBackchannelAuthenticationRequest(ctx context.Context, requestID string) error
	// RemoveBackchannelAuthenticationRequestsBySubject deletes every request
	// whose GrantSubjectId() equals subjectId, for every client, and returns
	// how many were removed. The SubjectId field of the record must not be
	// used for this: it usually holds the login hint and does not identify the
	// user. Neither the status of a request (pending, approved, denied or
	// consumed) nor whether it has expired matters. Zero matches return
	// (0, nil); an empty subjectId matches nothing (requests without a user
	// are never selected).
	//
	// A host may write or replace the Subject of a request when it records
	// the user's decision, so an adapter must set its subject field on every
	// update as well.
	//
	// UpdateBackchannelAuthenticationRequest of a removed request fails with
	// ErrNotFound and does not create it again. When an update and a removal
	// run concurrently and the request matches the removal both before and
	// after the update, the request is gone once both have returned,
	// whichever came first. When the update changes the user, the removal
	// takes the request if it matches at that moment.
	RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error)
	// RemoveBackchannelAuthenticationRequestsBySubjectAndClient is
	// RemoveBackchannelAuthenticationRequestsBySubject limited to the requests
	// whose ClientId equals clientId. If either argument is empty, nothing
	// matches.
	RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error)
	// RemoveExpired removes CIBA requests whose ExpirationTime precedes cutoff,
	// returning how many were removed. It reclaims space only; expiry judgement
	// remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// AuthorizationCodeStore stores authorization codes by caller-supplied handle.
type AuthorizationCodeStore interface {
	// StoreAuthorizationCode writes a code under the caller-supplied handle.
	// The write is insert-only: a handle that already exists fails with
	// ErrDuplicateHandle and the stored record is left unchanged.
	StoreAuthorizationCode(ctx context.Context, handle string, code *models.AuthorizationCode) error
	// GetAuthorizationCode returns an independent copy of the stored code.
	// The caller may mutate the returned value without affecting the store.
	GetAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error)
	// TakeAuthorizationCode atomically removes the code stored under handle
	// and returns an independent copy of it. A miss returns (nil,
	// ErrNotFound). Of any number of concurrent takes of the same handle,
	// exactly one succeeds; every other caller observes ErrNotFound. The
	// store does not judge expiry: an expired code is taken like any other.
	// Redemption must use this method instead of a Get followed by a Remove.
	// The caller's cancellation and deadline propagate to the adapter as for
	// every other method.
	TakeAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error)
	// RemoveAuthorizationCode deletes the code stored under handle. Removing
	// a handle that does not exist returns nil.
	RemoveAuthorizationCode(ctx context.Context, handle string) error
	// RemoveAuthorizationCodesByClient deletes every code whose ClientId
	// equals clientId and returns how many were removed. Zero matches return
	// (0, nil); an empty clientId matches nothing. An adapter without
	// transactions may complete partially but must then return an error.
	// Context semantics are those of every other method.
	RemoveAuthorizationCodesByClient(ctx context.Context, clientId string) (int, error)
	// RemoveAuthorizationCodesBySession deletes every code whose SessionId
	// equals sessionId and returns how many were removed. Zero matches return
	// (0, nil); an empty sessionId matches nothing (codes without a session
	// are never selected). An adapter without transactions may complete
	// partially but must then return an error. Context semantics are those of
	// every other method.
	RemoveAuthorizationCodesBySession(ctx context.Context, sessionId string) (int, error)
	// RemoveAuthorizationCodesBySubject deletes every code whose SubjectId()
	// equals subjectId, for every client, and returns how many were removed.
	// Zero matches return (0, nil); an empty subjectId matches nothing.
	RemoveAuthorizationCodesBySubject(ctx context.Context, subjectId string) (int, error)
	// RemoveAuthorizationCodesBySubjectAndClient is
	// RemoveAuthorizationCodesBySubject limited to the codes whose ClientId
	// equals clientId. If either argument is empty, nothing matches.
	RemoveAuthorizationCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error)
	// RemoveExpired removes codes whose creation time plus lifetime precedes
	// cutoff, returning how many were removed. It reclaims space only; expiry
	// judgement remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// PushedAuthorizationRequestStore stores pushed authorization requests (RFC
// 9126) by key. Every key comes from PushedAuthorizationRequestKey: the store
// never sees the request_uri handed to the client, and it never generates
// handles. Payload is opaque protected bytes; ClientId and the three time
// fields are the visible fields an adapter may index. EntryExpiration ends the
// handle's validity as an entry point and is judged by the core;
// RetentionExpiration adds the grace of the interaction round trip and is the
// only field reclamation looks at. The port offers no enumeration, by client
// or otherwise.
type PushedAuthorizationRequestStore interface {
	// StorePushedAuthorizationRequest writes a request under key. The write
	// is insert-only: a key that already exists fails with
	// ErrDuplicateHandle and the stored record is left unchanged.
	StorePushedAuthorizationRequest(ctx context.Context, key string, request *models.PushedAuthorizationRequest) error
	// GetPushedAuthorizationRequest returns an independent copy of the
	// request stored under key without consuming it. A miss returns (nil,
	// ErrNotFound). The store does not judge expiry.
	GetPushedAuthorizationRequest(ctx context.Context, key string) (*models.PushedAuthorizationRequest, error)
	// TakePushedAuthorizationRequest atomically removes the request stored
	// under key and returns an independent copy of it. A miss returns (nil,
	// ErrNotFound). Of any number of concurrent takes of the same key,
	// exactly one succeeds; every other caller observes ErrNotFound. The
	// store does not judge expiry: an expired request is taken like any
	// other.
	TakePushedAuthorizationRequest(ctx context.Context, key string) (*models.PushedAuthorizationRequest, error)
	// RemoveExpired removes requests whose RetentionExpiration precedes
	// cutoff, returning how many were removed. A request whose
	// EntryExpiration has passed but whose RetentionExpiration has not stays.
	// It reclaims space only; expiry judgement remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// RefreshTokenStore stores refresh tokens by caller-supplied handle.
type RefreshTokenStore interface {
	// StoreRefreshToken writes a token under the caller-supplied handle.
	// The write is insert-only: a handle that already exists fails with
	// ErrDuplicateHandle and the stored record is left unchanged. The stored
	// copy carries version 1, and the caller's token.Version is written back
	// with the same value.
	StoreRefreshToken(ctx context.Context, handle string, token *models.RefreshToken) error
	// GetRefreshToken returns an independent copy of the stored token.
	// The caller may mutate the returned value without affecting the store.
	GetRefreshToken(ctx context.Context, handle string) (*models.RefreshToken, error)
	// UpdateRefreshToken replaces the stored token under an optimistic
	// concurrency check: the update succeeds only when the stored version
	// equals expectedVersion, and the new stored copy carries version
	// expectedVersion+1, written back to the caller's token.Version. A
	// mismatch fails with ErrVersionConflict and the stored record is left
	// unchanged. A handle that does not exist fails with ErrNotFound and no
	// record is created.
	UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error
	// RemoveRefreshToken deletes the token stored under handle. Removing a
	// handle that does not exist returns nil.
	RemoveRefreshToken(ctx context.Context, handle string) error
	// RemoveRefreshTokensByClient deletes every token whose ClientId equals
	// clientId and returns how many were removed. Zero matches return (0,
	// nil); an empty clientId matches nothing. An adapter without
	// transactions may complete partially but must then return an error.
	// Context semantics are those of every other method.
	RemoveRefreshTokensByClient(ctx context.Context, clientId string) (int, error)
	// RemoveRefreshTokensBySession deletes every token whose SessionId equals
	// sessionId and returns how many were removed. Zero matches return (0,
	// nil); an empty sessionId matches nothing (tokens without a session are
	// never selected). An adapter without transactions may complete partially
	// but must then return an error. Context semantics are those of every
	// other method.
	RemoveRefreshTokensBySession(ctx context.Context, sessionId string) (int, error)
	// RemoveOnlineRefreshTokensBySession deletes every token whose SessionId
	// equals sessionId and whose AuthorizedScopes does not contain the exact
	// element "offline_access", and returns how many were removed. Tokens
	// that hold offline_access are kept; a scope that merely contains the
	// text (such as "offline_access_extended") does not count as offline.
	// Zero matches return (0, nil); an empty sessionId matches nothing
	// (tokens without a session are never selected). An adapter without
	// transactions may complete partially but must then return an error.
	// Context semantics are those of every other method.
	RemoveOnlineRefreshTokensBySession(ctx context.Context, sessionId string) (int, error)
	// RemoveRefreshTokensBySubject deletes every token whose SubjectId()
	// equals subjectId, for every client, and returns how many were removed.
	// Expired tokens and tokens marked consumed are removed too. Zero matches
	// return (0, nil); an empty subjectId matches nothing.
	//
	// The removal should be serializable with StoreRefreshToken,
	// UpdateRefreshToken and RemoveRefreshToken for the same subject, that
	// is, have the effect of running them one after the other. A rotation
	// stores the successor before it updates the rotated token, so a removal
	// that only sees the records present when its statement started can miss
	// a successor that is then delivered to the client. The caller repeats
	// the removal to narrow that gap; only a serializable removal closes it.
	RemoveRefreshTokensBySubject(ctx context.Context, subjectId string) (int, error)
	// RemoveRefreshTokensBySubjectAndClient is RemoveRefreshTokensBySubject
	// limited to the tokens whose ClientId equals clientId. If either
	// argument is empty, nothing matches.
	RemoveRefreshTokensBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error)
	// RemoveExpired removes tokens whose creation time plus lifetime precedes
	// cutoff, returning how many were removed. It reclaims space only; expiry
	// judgement remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// ReferenceTokenStore stores reference access tokens by caller-supplied handle.
type ReferenceTokenStore interface {
	// StoreReferenceToken writes a token under the caller-supplied handle.
	// The write is insert-only: a handle that already exists fails with
	// ErrDuplicateHandle and the stored record is left unchanged.
	StoreReferenceToken(ctx context.Context, handle string, token *models.Token) error
	// GetReferenceToken returns an independent copy of the stored token.
	// The caller may mutate the returned value without affecting the store.
	GetReferenceToken(ctx context.Context, handle string) (*models.Token, error)
	// RemoveReferenceToken deletes the token stored under handle. Removing a
	// handle that does not exist returns nil.
	RemoveReferenceToken(ctx context.Context, handle string) error
	// RemoveReferenceTokens deletes every token whose GrantSubjectId() and
	// ClientId match the pair. A pair that matches nothing returns nil:
	// refresh-token revocation calls this before removing the refresh token,
	// and under concurrent revocation or a retried revocation the tokens may
	// already be gone. Unlike the scoped removals, an empty subjectId matches
	// the client's tokens whose GrantSubjectId() is empty.
	RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error
	// RemoveReferenceTokensBySubject deletes every token whose
	// GrantSubjectId() equals subjectId, for every client, and returns how
	// many were removed. Zero matches return (0, nil); an empty subjectId
	// matches nothing (tokens issued without a user are never selected).
	RemoveReferenceTokensBySubject(ctx context.Context, subjectId string) (int, error)
	// RemoveReferenceTokensByClient deletes every token whose ClientId equals
	// clientId and returns how many were removed. Zero matches return (0,
	// nil); an empty clientId matches nothing. An adapter without
	// transactions may complete partially but must then return an error.
	// Context semantics are those of every other method.
	RemoveReferenceTokensByClient(ctx context.Context, clientId string) (int, error)
	// RemoveReferenceTokensBySession deletes every token whose SessionId()
	// (the sid claim) equals sessionId and returns how many were removed.
	// Zero matches return (0, nil); an empty sessionId matches nothing
	// (tokens without a sid claim are never selected). An adapter without
	// transactions may complete partially but must then return an error.
	// Context semantics are those of every other method.
	RemoveReferenceTokensBySession(ctx context.Context, sessionId string) (int, error)
	// RemoveExpired removes tokens whose creation time plus lifetime precedes
	// cutoff, returning how many were removed. It reclaims space only; expiry
	// judgement remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// UserConsentStore stores user consent grants.
type UserConsentStore interface {
	// StoreUserConsent writes a consent under the caller-supplied
	// subject+client natural key. The write is an upsert: storing a consent
	// for a subject/client pair that already exists replaces the stored
	// record, because repeated authorization decisions naturally overwrite
	// the earlier decision.
	StoreUserConsent(ctx context.Context, consent *models.Consent) error
	GetUserConsent(ctx context.Context, subjectId, clientId string) (*models.Consent, error)
	GetAllUserConsents(ctx context.Context, subjectId string) ([]*models.Consent, error)
	// RemoveUserConsent deletes the consent stored for the subject/client
	// pair. Removing a pair that does not exist returns nil.
	RemoveUserConsent(ctx context.Context, subjectId, clientId string) error
	// RemoveUserConsentsByClient deletes every consent whose ClientId equals
	// clientId and returns how many were removed. Zero matches return (0,
	// nil); an empty clientId matches nothing. An adapter without
	// transactions may complete partially but must then return an error.
	// Context semantics are those of every other method.
	RemoveUserConsentsByClient(ctx context.Context, clientId string) (int, error)
	// RemoveUserConsentsBySubject deletes every consent whose SubjectId
	// equals subjectId, for every client, and returns how many were removed.
	// Zero matches return (0, nil); an empty subjectId matches nothing.
	RemoveUserConsentsBySubject(ctx context.Context, subjectId string) (int, error)
	// RemoveExpired removes consents whose Expiration is set and precedes
	// cutoff, returning how many were removed. It reclaims space only; expiry
	// judgement remains on the core side.
	RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}

// SigningCredentialStore exposes signing credentials to token services.
// Credentials are configuration data without a lifecycle, so the store carries
// no reclamation method.
type SigningCredentialStore interface {
	GetSigningCredentials(ctx context.Context) (*tokens.SigningCredentials, error)
}

// ValidationKeysStore exposes validation keys to token validators. Keys are
// configuration data without a lifecycle, so the store carries no reclamation
// method.
type ValidationKeysStore interface {
	GetValidationKeys(ctx context.Context) ([]*core_models.SecurityKeyInfo, error)
}
