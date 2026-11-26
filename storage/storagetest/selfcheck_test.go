// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// A suite that fails marks the test it runs in as failed, so the checks that
// the suite rejects flawed doubles cannot run it in this process. They run
// this test binary again instead, selecting TestDoubleRunsSuite and naming
// the double through doubleEnv, and read the child's exit status and output.
// Each flawed double carries exactly one defect, and the MUST cases that fail
// on it must be exactly the ones listed for it.

const (
	doubleEnv        = "WICKET_STORAGETEST_DOUBLE"
	childEntry       = "TestDoubleRunsSuite"
	failedMustPrefix = "--- FAIL: " + childEntry + "/MUST/"
)

// suiteDouble names a store double and how the child runs the suite on it.
type suiteDouble struct {
	name string
	run  func(t *testing.T)
	// rejectedBy is the exact set of MUST cases that fail on the double, in
	// any order; empty for a reference double, which must pass.
	rejectedBy []string
}

// refreshRoundTripCases are the MUST cases a refresh token double that loses
// a field of the access token models or the proof binding fails.
var refreshRoundTripCases = []string{"AccessTokenAndProofBindingRoundTrip"}

// clientRoundTripCases are the MUST cases that compare a client read back
// from the store with the registered one field by field; a double that loses
// one client field fails every one of them.
var clientRoundTripCases = []string{
	"RegisterRoundTrip",
	"DuplicateRegistrationRejected",
	"UpdateWithExpectedRevision",
	"VersionConflictKeepsRecord",
	"ConflictRetryAfterReload",
}

func flawedRefresh(flaw func(*models.RefreshToken), onStore bool) func(t *testing.T) {
	return func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: flaw, onStore: onStore}
		})
	}
}

func flawedClient(flaw func(*models.Client)) func(t *testing.T) {
	return func(t *testing.T) {
		RunClientRegistrationStoreSuite(t, func() storage.ClientRegistrationStore {
			return &lossyClientRegistrationStore{fakeClientRegistrationStore: newFakeClientRegistrationStore(), flaw: flaw}
		})
	}
}

func flawedDevices(newStore func() storage.DeviceFlowStore) func(t *testing.T) {
	return func(t *testing.T) { RunDeviceFlowStoreSuite(t, newStore) }
}

func flawedBackchannel(newStore func() storage.BackchannelAuthenticationRequestStore) func(t *testing.T) {
	return func(t *testing.T) { RunBackchannelAuthenticationRequestStoreSuite(t, newStore) }
}

func flawedPersistedGrants(newStore func() storage.PersistedGrantStore) func(t *testing.T) {
	return func(t *testing.T) { RunPersistedGrantStoreSuite(t, newStore) }
}

var suiteDoubles = []suiteDouble{
	// Reference doubles: the independent fakes without a defect pass, with
	// and without the MAY cases.
	{name: "reference-authorization-code", run: func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore { return newFakeAuthorizationCodeStore() })
	}},
	{name: "reference-authorization-code-with-may", run: func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore { return newFakeAuthorizationCodeStore() }, WithMay(true))
	}},
	{name: "reference-refresh-token", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore { return newFakeRefreshTokenStore() })
	}},
	{name: "reference-refresh-token-with-may", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore { return newFakeRefreshTokenStore() }, WithMay(true))
	}},
	{name: "reference-client-registration", run: func(t *testing.T) {
		RunClientRegistrationStoreSuite(t, func() storage.ClientRegistrationStore { return newFakeClientRegistrationStore() })
	}},
	{name: "reference-client-registration-with-may", run: func(t *testing.T) {
		RunClientRegistrationStoreSuite(t, func() storage.ClientRegistrationStore { return newFakeClientRegistrationStore() }, WithMay(true))
	}},
	{name: "reference-device-flow", run: func(t *testing.T) {
		RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore { return newFakeDeviceFlowStore() })
	}},
	{name: "reference-device-flow-with-may", run: func(t *testing.T) {
		RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore { return newFakeDeviceFlowStore() }, WithMay(true))
	}},
	{name: "reference-backchannel", run: func(t *testing.T) {
		RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore { return newFakeBackchannelStore() })
	}},
	{name: "reference-persisted-grant", run: func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore { return newFakePersistedGrantStore() })
	}},
	{name: "reference-persisted-grant-with-may", run: func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore { return newFakePersistedGrantStore() }, WithMay(true))
	}},

	// Refresh token doubles that lose one field.
	{name: "refresh-drops-consumed-time", run: flawedRefresh(func(token *models.RefreshToken) {
		token.ConsumedTime = nil
	}, true), rejectedBy: []string{"ConsumedMarkRoundTrips"}},
	{name: "refresh-drops-rotated-to", run: flawedRefresh(func(token *models.RefreshToken) {
		token.RotatedTo = ""
	}, true), rejectedBy: []string{"ConsumedMarkRoundTrips"}},
	{name: "refresh-drops-access-token-client-id", run: flawedRefresh(func(token *models.RefreshToken) {
		for _, access := range token.AccessTokens {
			access.ClientId = ""
		}
	}, true), rejectedBy: refreshRoundTripCases},
	{name: "refresh-drops-access-token-type", run: flawedRefresh(func(token *models.RefreshToken) {
		for _, access := range token.AccessTokens {
			access.AccessTokenType = 0
		}
	}, true), rejectedBy: refreshRoundTripCases},
	{name: "refresh-keeps-only-default-access-token", run: flawedRefresh(func(token *models.RefreshToken) {
		for resource := range token.AccessTokens {
			if resource != "" {
				delete(token.AccessTokens, resource)
			}
		}
	}, true), rejectedBy: refreshRoundTripCases},
	{name: "refresh-drops-proof-binding", run: flawedRefresh(func(token *models.RefreshToken) {
		token.DPoPKeyThumbprint = ""
	}, true), rejectedBy: refreshRoundTripCases},
	{name: "refresh-drops-proof-binding-on-update", run: flawedRefresh(func(token *models.RefreshToken) {
		token.DPoPKeyThumbprint = ""
	}, false), rejectedBy: refreshRoundTripCases},
	{name: "refresh-drops-access-token-include-jwt-id", run: flawedRefresh(func(token *models.RefreshToken) {
		for _, access := range token.AccessTokens {
			access.IncludeJwtId = false
		}
	}, true), rejectedBy: refreshRoundTripCases},
	{name: "refresh-drops-access-token-include-jwt-id-on-update", run: flawedRefresh(func(token *models.RefreshToken) {
		for _, access := range token.AccessTokens {
			access.IncludeJwtId = false
		}
	}, false), rejectedBy: refreshRoundTripCases},
	// Refresh token doubles whose update of a missing handle is wrong.
	{name: "refresh-update-upserts-missing-handle", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &upsertingRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"UpdateMissingHandleNotFound"}},
	{name: "refresh-update-missing-returns-opaque-error", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &opaqueMissingRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"UpdateMissingHandleNotFound"}},
	{name: "refresh-update-missing-returns-version-conflict", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &conflictMissingRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"UpdateMissingHandleNotFound"}},
	// A refresh token double that checks the version and writes in two steps.
	{name: "refresh-check-then-write", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return newCheckThenWriteRefreshTokenStore()
		})
	}, rejectedBy: []string{"ConcurrentUpdateSucceedsOnce"}},

	// Refresh token doubles whose removal of a session's online tokens is
	// wrong.
	{name: "refresh-online-removal-ignores-scope", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &scopeBlindOnlineRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"RemoveOnlineBySessionIsolated"}},
	{name: "refresh-online-removal-matches-offline-substring", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &substringOnlineRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"RemoveOnlineBySessionIsolated"}},

	// An authorization code double that loses the proof binding.
	{name: "authorization-code-drops-proof-binding", run: func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
			return &lossyAuthorizationCodeStore{fakeAuthorizationCodeStore: newFakeAuthorizationCodeStore()}
		})
	}, rejectedBy: []string{"ProofBindingRoundTrips"}},

	// Client registration doubles that lose one client field.
	{name: "client-drops-initiate-login-uri", run: flawedClient(func(client *models.Client) {
		client.InitiateLoginUri = ""
	}), rejectedBy: clientRoundTripCases},
	{name: "client-drops-require-dpop", run: flawedClient(func(client *models.Client) {
		client.RequireDPoP = false
	}), rejectedBy: clientRoundTripCases},
	{name: "client-drops-backchannel-authentication-request-signing-algorithm", run: flawedClient(func(client *models.Client) {
		client.BackchannelAuthenticationRequestSigningAlgorithm = ""
	}), rejectedBy: clientRoundTripCases},

	// Device-flow doubles whose removal by session is wrong.
	{name: "device-session-removal-removes-nothing", run: flawedDevices(func() storage.DeviceFlowStore {
		return &noopSessionRemovalDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore()}
	}), rejectedBy: []string{"RemoveBySessionIsolated"}},
	{name: "device-session-removal-removes-everything", run: flawedDevices(func() storage.DeviceFlowStore {
		return &removeAllDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore()}
	}), rejectedBy: []string{"RemoveBySessionIsolated", "ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "device-session-removal-ignores-approval-session", run: flawedDevices(func() storage.DeviceFlowStore {
		return newStoredSessionDeviceFlowStore()
	}), rejectedBy: []string{"RemoveBySessionIsolated"}},

	// Device-flow doubles whose update guard or take is wrong.
	{name: "device-update-ignores-version", run: flawedDevices(func() storage.DeviceFlowStore {
		return &versionBlindDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore()}
	}), rejectedBy: []string{"UpdateVersionGuarded", "ConcurrentUpdatesExactlyOnce"}},
	{name: "device-update-check-then-write", run: flawedDevices(func() storage.DeviceFlowStore {
		return &checkThenWriteDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore()}
	}), rejectedBy: []string{"ConcurrentUpdatesExactlyOnce"}},
	{name: "device-take-find-then-remove", run: flawedDevices(func() storage.DeviceFlowStore {
		return &findThenRemoveDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore()}
	}), rejectedBy: []string{"TakeExactlyOnceUnderConcurrency"}},

	// CIBA request doubles whose update guard is wrong.
	{name: "backchannel-update-ignores-version", run: flawedBackchannel(func() storage.BackchannelAuthenticationRequestStore {
		return &versionBlindBackchannelStore{fakeBackchannelStore: newFakeBackchannelStore()}
	}), rejectedBy: []string{"UpdateVersionGuarded", "ConcurrentUpdatesExactlyOnce"}},
	{name: "backchannel-update-check-then-write", run: flawedBackchannel(func() storage.BackchannelAuthenticationRequestStore {
		return &checkThenWriteBackchannelStore{fakeBackchannelStore: newFakeBackchannelStore()}
	}), rejectedBy: []string{"ConcurrentUpdatesExactlyOnce"}},

	// Persisted grant doubles whose filtered removal is wrong.
	{name: "persisted-grant-removal-ignores-client-id", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &ignoringFilterPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), ignore: func(f *storage.PersistedGrantFilter) {
			f.ClientId = ""
		}}
	}), rejectedBy: []string{"RemoveAllByClientOnly"}},
	{name: "persisted-grant-removal-ignores-session-id", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &ignoringFilterPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), ignore: func(f *storage.PersistedGrantFilter) {
			f.SessionId = ""
		}}
	}), rejectedBy: []string{"RemoveAllBySessionOnly"}},
	{name: "persisted-grant-removal-binds-unset-session-id-as-empty", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &emptySessionBindingPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllRevokesByFilter", "RemoveAllByClientOnly", "RemoveAllBySubjectOnly"}},
	{name: "persisted-grant-removal-validates-like-before-0-8-0", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &legacyValidatePersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllByClientOnly"}},
	{name: "persisted-grant-removal-removes-everything", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &removeEverythingPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllRevokesByFilter", "RemoveAllByClientOnly", "RemoveAllBySessionOnly", "RemoveAllBySubjectOnly"}},
	{name: "persisted-grant-removal-ignores-subject-id", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &ignoringFilterPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), ignore: func(f *storage.PersistedGrantFilter) {
			f.SubjectId = ""
		}}
	}), rejectedBy: []string{"RemoveAllBySubjectOnly"}},
	{name: "persisted-grant-removal-binds-unset-client-id-as-empty", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &emptyClientBindingPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllBySessionOnly", "RemoveAllBySubjectOnly"}},
}

// TestDoubleRunsSuite is the child entry. Run normally it does nothing; with
// doubleEnv set it runs the suite against the named double.
func TestDoubleRunsSuite(t *testing.T) {
	name := os.Getenv(doubleEnv)
	if name == "" {
		return
	}
	for _, double := range suiteDoubles {
		if double.name == name {
			double.run(t)
			return
		}
	}
	t.Fatalf("%s names an unknown double %q", doubleEnv, name)
}

// runChildSuite runs the suite against the named double in a child process
// and returns its combined output and whether it exited with a failure.
func runChildSuite(t *testing.T, double string) (output string, failed bool) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+childEntry+"$", "-test.v", "-test.count=1", "-test.timeout=2m")
	cmd.Env = append(os.Environ(), doubleEnv+"="+double)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), false
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("running the suite against %s in a child process: %v", double, err)
	}
	return string(out), true
}

// failedMustCases returns the sorted names of the MUST cases the child's
// verbose output reports as failed.
func failedMustCases(output string) []string {
	var names []string
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), failedMustPrefix)
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, " ")
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestSelfCheckSuiteJudgesEveryDouble(t *testing.T) {
	t.Parallel()
	for _, double := range suiteDoubles {
		t.Run(double.name, func(t *testing.T) {
			t.Parallel()
			output, failed := runChildSuite(t, double.name)
			if len(double.rejectedBy) == 0 {
				if failed {
					t.Fatalf("the suite rejected %s; child output:\n%s", double.name, output)
				}
				return
			}
			if !failed {
				t.Fatalf("the suite accepted %s; child output:\n%s", double.name, output)
			}
			want := slices.Clone(double.rejectedBy)
			slices.Sort(want)
			if got := failedMustCases(output); !slices.Equal(got, want) {
				t.Fatalf("failing MUST cases for %s = %v, want %v; child output:\n%s", double.name, got, want, output)
			}
		})
	}
}

// copyRefreshToken returns a copy of token that shares no access token model
// with it, so a flaw applied to the copy reaches neither the caller's token
// nor a record the store already holds.
func copyRefreshToken(token *models.RefreshToken) *models.RefreshToken {
	clone := *token
	if token.AccessTokens != nil {
		clone.AccessTokens = make(map[string]*models.Token, len(token.AccessTokens))
		for resource, access := range token.AccessTokens {
			if access == nil {
				clone.AccessTokens[resource] = nil
				continue
			}
			accessCopy := *access
			clone.AccessTokens[resource] = &accessCopy
		}
	}
	return &clone
}

// lossyRefreshTokenStore applies flaw to a copy of every token it is given
// to update, and of every token it is given to store when onStore is set.
type lossyRefreshTokenStore struct {
	*fakeRefreshTokenStore
	flaw    func(*models.RefreshToken)
	onStore bool
}

func (s *lossyRefreshTokenStore) StoreRefreshToken(ctx context.Context, handle string, token *models.RefreshToken) error {
	if !s.onStore {
		return s.fakeRefreshTokenStore.StoreRefreshToken(ctx, handle, token)
	}
	lossy := copyRefreshToken(token)
	s.flaw(lossy)
	err := s.fakeRefreshTokenStore.StoreRefreshToken(ctx, handle, lossy)
	if err == nil {
		token.Version = lossy.Version
	}
	return err
}

func (s *lossyRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	lossy := copyRefreshToken(token)
	s.flaw(lossy)
	err := s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, lossy, expectedVersion)
	if err == nil {
		token.Version = lossy.Version
	}
	return err
}

// checkThenWriteBarrier is how long an update waits, after reading the
// version, for a second update to read it too. It is generous so that a
// loaded machine (parallel child processes, -race) still lets the second
// concurrent update read the version in time; an update the barrier has
// already released, or a store's first sequential update, waits at most
// this long once.
const checkThenWriteBarrier = 1 * time.Second

// checkThenWriteRefreshTokenStore compares the version and writes the token
// under two separate lock holds. Between them every update waits until a
// second update has read the version (or checkThenWriteBarrier passes), so
// concurrent updates under the same expected version deterministically all
// see it match and more than one succeeds.
type checkThenWriteRefreshTokenStore struct {
	*fakeRefreshTokenStore
	barrierMu sync.Mutex
	readers   int
	released  chan struct{}
}

func newCheckThenWriteRefreshTokenStore() *checkThenWriteRefreshTokenStore {
	return &checkThenWriteRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), released: make(chan struct{})}
}

func (s *checkThenWriteRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	s.mu.Lock()
	current, ok := s.items[handle]
	version := 0
	if ok {
		version = current.Version
	}
	s.mu.Unlock()

	s.barrierMu.Lock()
	s.readers++
	if s.readers == 2 {
		close(s.released)
	}
	s.barrierMu.Unlock()
	select {
	case <-s.released:
	case <-time.After(checkThenWriteBarrier):
	}

	if !ok {
		return storage.ErrNotFound
	}
	if version != expectedVersion {
		return storage.ErrVersionConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := *token
	stored.Version = expectedVersion + 1
	s.items[handle] = &stored
	token.Version = stored.Version
	return nil
}

// lossyAuthorizationCodeStore stores a copy of every code without its proof
// binding.
type lossyAuthorizationCodeStore struct {
	*fakeAuthorizationCodeStore
}

func (s *lossyAuthorizationCodeStore) StoreAuthorizationCode(ctx context.Context, handle string, code *models.AuthorizationCode) error {
	lossy := *code
	lossy.DPoPKeyThumbprint = ""
	return s.fakeAuthorizationCodeStore.StoreAuthorizationCode(ctx, handle, &lossy)
}

// lossyClientRegistrationStore applies flaw to every client it reads back.
// The fake decodes a fresh client on every read, so the flaw reaches neither
// the caller's registration nor the stored row.
type lossyClientRegistrationStore struct {
	*fakeClientRegistrationStore
	flaw func(*models.Client)
}

func (s *lossyClientRegistrationStore) FindClientRegistration(ctx context.Context, clientId string) (*models.ClientRegistration, error) {
	registration, err := s.fakeClientRegistrationStore.FindClientRegistration(ctx, clientId)
	if err != nil {
		return nil, err
	}
	s.flaw(registration.Client)
	return registration, nil
}

func (s *lossyClientRegistrationStore) FindClientById(ctx context.Context, clientId string) (*models.Client, error) {
	registration, err := s.FindClientRegistration(ctx, clientId)
	if err != nil {
		return nil, err
	}
	return registration.Client, nil
}

func (s *lossyClientRegistrationStore) FindClientsByAllowedOrigin(ctx context.Context, origin string) ([]*models.Client, error) {
	clients, err := s.fakeClientRegistrationStore.FindClientsByAllowedOrigin(ctx, origin)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		s.flaw(client)
	}
	return clients, nil
}

// scopeBlindOnlineRefreshTokenStore removes every token of the session,
// offline ones included.
type scopeBlindOnlineRefreshTokenStore struct {
	*fakeRefreshTokenStore
}

func (s *scopeBlindOnlineRefreshTokenStore) RemoveOnlineRefreshTokensBySession(ctx context.Context, sessionId string) (int, error) {
	return s.RemoveRefreshTokensBySession(ctx, sessionId)
}

// substringOnlineRefreshTokenStore takes any scope containing the text
// offline_access for offline, keeping tokens it should remove.
type substringOnlineRefreshTokenStore struct {
	*fakeRefreshTokenStore
}

func (s *substringOnlineRefreshTokenStore) RemoveOnlineRefreshTokensBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for handle, token := range s.items {
		offline := slices.ContainsFunc(token.AuthorizedScopes, func(scope string) bool {
			return strings.Contains(scope, "offline_access")
		})
		if token.SessionId == sessionId && !offline {
			delete(s.items, handle)
			count++
		}
	}
	return count, nil
}

// noopSessionRemovalDeviceFlowStore removes nothing by session.
type noopSessionRemovalDeviceFlowStore struct {
	*fakeDeviceFlowStore
}

func (s *noopSessionRemovalDeviceFlowStore) RemoveDeviceCodesBySession(ctx context.Context, sessionId string) (int, error) {
	return 0, nil
}

// removeAllDeviceFlowStore removes every record whatever the session.
type removeAllDeviceFlowStore struct {
	*fakeDeviceFlowStore
}

func (s *removeAllDeviceFlowStore) RemoveDeviceCodesBySession(ctx context.Context, sessionId string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := len(s.rows)
	clear(s.rows)
	return count, nil
}

// versionBlindDeviceFlowStore replaces the record whatever version the caller
// expects, still moving the stored version one step forward.
type versionBlindDeviceFlowStore struct {
	*fakeDeviceFlowStore
}

func (s *versionBlindDeviceFlowStore) UpdateByUserCode(ctx context.Context, userCode string, data *models.DeviceCode, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, row := s.byUserCode(userCode)
	if row == nil {
		return storage.ErrNotFound
	}
	data.Version = row.data.Version + 1
	row.data = *data
	return nil
}

// checkThenWriteDeviceFlowStore compares the version and writes the record
// under two separate lock holds, yielding in between, so concurrent updates
// under the same expected version can all see it match.
type checkThenWriteDeviceFlowStore struct {
	*fakeDeviceFlowStore
}

func (s *checkThenWriteDeviceFlowStore) UpdateByUserCode(ctx context.Context, userCode string, data *models.DeviceCode, expectedVersion int) error {
	s.mu.Lock()
	_, row := s.byUserCode(userCode)
	version := 0
	if row != nil {
		version = row.data.Version
	}
	s.mu.Unlock()

	runtime.Gosched()

	if row == nil {
		return storage.ErrNotFound
	}
	if version != expectedVersion {
		return storage.ErrVersionConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data.Version = expectedVersion + 1
	row.data = *data
	return nil
}

// versionBlindBackchannelStore replaces the request whatever version the
// caller expects, still moving the stored version one step forward.
type versionBlindBackchannelStore struct {
	*fakeBackchannelStore
}

func (s *versionBlindBackchannelStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[requestID]
	if !ok {
		return storage.ErrNotFound
	}
	data.Version = row.Version + 1
	s.rows[requestID] = *data
	return nil
}

// checkThenWriteBackchannelStore compares the version and writes the request
// under two separate lock holds, yielding in between, so concurrent updates
// under the same expected version can all see it match.
type checkThenWriteBackchannelStore struct {
	*fakeBackchannelStore
}

func (s *checkThenWriteBackchannelStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.mu.Lock()
	row, ok := s.rows[requestID]
	s.mu.Unlock()

	runtime.Gosched()

	if !ok {
		return storage.ErrNotFound
	}
	if row.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data.Version = expectedVersion + 1
	s.rows[requestID] = *data
	return nil
}

// findThenRemoveDeviceFlowStore takes a record as a find followed, after a
// yield, by a separate removal, so concurrent takes can all find it.
type findThenRemoveDeviceFlowStore struct {
	*fakeDeviceFlowStore
}

func (s *findThenRemoveDeviceFlowStore) TakeByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error) {
	data, err := s.FindByDeviceCode(ctx, deviceCode)
	if err != nil {
		return nil, err
	}
	runtime.Gosched()
	if err := s.RemoveByDeviceCode(ctx, deviceCode); err != nil {
		return nil, err
	}
	return data, nil
}

// storedSessionDeviceFlowStore indexes the session a record carries when it
// is stored and removes by that index only, missing the session written when
// the flow is approved.
type storedSessionDeviceFlowStore struct {
	*fakeDeviceFlowStore
	indexMu   sync.Mutex
	sessionOf map[string]string // device code -> session at store time
}

func newStoredSessionDeviceFlowStore() *storedSessionDeviceFlowStore {
	return &storedSessionDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore(), sessionOf: map[string]string{}}
}

func (s *storedSessionDeviceFlowStore) StoreDeviceAuthorization(ctx context.Context, deviceCode string, userCode string, data *models.DeviceCode) error {
	if err := s.fakeDeviceFlowStore.StoreDeviceAuthorization(ctx, deviceCode, userCode, data); err != nil {
		return err
	}
	s.indexMu.Lock()
	defer s.indexMu.Unlock()
	s.sessionOf[deviceCode] = data.SessionId
	return nil
}

func (s *storedSessionDeviceFlowStore) RemoveDeviceCodesBySession(ctx context.Context, sessionId string) (int, error) {
	if sessionId == "" {
		return 0, nil
	}
	s.indexMu.Lock()
	defer s.indexMu.Unlock()
	count := 0
	for deviceCode, indexed := range s.sessionOf {
		if indexed != sessionId {
			continue
		}
		delete(s.sessionOf, deviceCode)
		if _, err := s.FindByDeviceCode(ctx, deviceCode); err != nil {
			continue
		}
		if err := s.RemoveByDeviceCode(ctx, deviceCode); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// ignoringFilterPersistedGrantStore removes by a copy of the filter from
// which ignore has cleared one field. A filter left without values removes
// nothing.
type ignoringFilterPersistedGrantStore struct {
	*fakePersistedGrantStore
	ignore func(*storage.PersistedGrantFilter)
}

func (s *ignoringFilterPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	narrowed := *filter
	s.ignore(&narrowed)
	if narrowed.Validate() != nil {
		return nil
	}
	return s.fakePersistedGrantStore.RemoveAll(ctx, &narrowed)
}

// emptySessionBindingPersistedGrantStore binds an unset SessionId of the
// removal filter as a required empty session, the way a query that always
// carries session_id = $n would, so it removes no grant that has a session
// unless the filter names that session.
type emptySessionBindingPersistedGrantStore struct {
	*fakePersistedGrantStore
}

func (s *emptySessionBindingPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if err := filter.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, row := range s.rows {
		if fakeGrantMatches(filter, &row) && row.SessionId == filter.SessionId {
			delete(s.rows, key)
		}
	}
	return nil
}

// legacyValidatePersistedGrantStore refuses a removal filter by the check
// PersistedGrantFilter.Validate made before v0.8.0, which judged a filter
// that sets only ClientId, ClientIds, Type or Types to have no values.
type legacyValidatePersistedGrantStore struct {
	*fakePersistedGrantStore
}

func (s *legacyValidatePersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if (filter.ClientId == "" || filter.ClientIds == nil) &&
		filter.SessionId == "" &&
		filter.SubjectId == "" &&
		(filter.Type == "" || filter.Types == nil) {
		return errors.New("No filter values set")
	}
	return s.fakePersistedGrantStore.RemoveAll(ctx, filter)
}

// removeEverythingPersistedGrantStore removes every grant whatever the
// filter.
type removeEverythingPersistedGrantStore struct {
	*fakePersistedGrantStore
}

func (s *removeEverythingPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.rows)
	return nil
}

// emptyClientBindingPersistedGrantStore binds an unset ClientId of the
// removal filter as a required empty client, the way a query that always
// carries client_id = $n would, so it removes no grant that has a client
// unless the filter names that client. A filter that lists ClientIds is
// bound as a list and matched as the fake matches it.
type emptyClientBindingPersistedGrantStore struct {
	*fakePersistedGrantStore
}

func (s *emptyClientBindingPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if err := filter.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bindsEmptyClient := filter.ClientId == "" && len(filter.ClientIds) == 0
	for key, row := range s.rows {
		if fakeGrantMatches(filter, &row) && (!bindsEmptyClient || row.ClientId == "") {
			delete(s.rows, key)
		}
	}
	return nil
}

// upsertingRefreshTokenStore creates the record when the handle to update
// does not exist, with version expectedVersion+1, the way an upsert would,
// and reports success.
type upsertingRefreshTokenStore struct {
	*fakeRefreshTokenStore
}

func (s *upsertingRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	err := s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
	if !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := *token
	stored.Version = expectedVersion + 1
	s.items[handle] = &stored
	token.Version = stored.Version
	return nil
}

// opaqueMissingRefreshTokenStore reports an update of a handle that does
// not exist with an error that does not wrap ErrNotFound, the way an adapter
// that only counts affected rows would.
type opaqueMissingRefreshTokenStore struct {
	*fakeRefreshTokenStore
}

func (s *opaqueMissingRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	err := s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
	if errors.Is(err, storage.ErrNotFound) {
		return errors.New("no rows affected")
	}
	return err
}

// conflictMissingRefreshTokenStore reports an update of a handle that does
// not exist as ErrVersionConflict, the way an adapter that runs
// UPDATE ... WHERE version = $n and judges only the affected rows would.
type conflictMissingRefreshTokenStore struct {
	*fakeRefreshTokenStore
}

func (s *conflictMissingRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	err := s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
	if errors.Is(err, storage.ErrNotFound) {
		return storage.ErrVersionConflict
	}
	return err
}
