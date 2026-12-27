// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/keymgmt/keymgmttest"
	"github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/session/sessiontest"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// A suite that fails marks the test it runs in as failed, so the checks that
// the suite rejects flawed doubles cannot run it in this process. They run
// this test binary again instead, selecting TestDoubleRunsSuite and naming
// the double through doubleEnv, and read the child's exit status and output.
// Each flawed double carries exactly one defect, and the cases that fail on it
// must be exactly the ones listed for it.

const (
	doubleEnv        = "WICKET_STORAGETEST_DOUBLE"
	childEntry       = "TestDoubleRunsSuite"
	failedMustPrefix = "--- FAIL: " + childEntry + "/MUST/"
	failedMayPrefix  = "--- FAIL: " + childEntry + "/MAY/"
)

// suiteDouble names a store double and how the child runs the suite on it.
type suiteDouble struct {
	name string
	run  func(t *testing.T)
	// rejectedBy is the exact set of MUST cases that fail on the double, in
	// any order. A reference double lists no case and must pass.
	rejectedBy []string
	// rejectedByMay is the same for the MAY cases, of a double whose run
	// enables them.
	rejectedByMay []string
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

type fixedClock struct{}

func (fixedClock) Now() time.Time { return fixedNow }

func flawedRefresh(flaw func(*models.RefreshToken), onStore bool) func(t *testing.T) {
	return func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: flaw, onStore: onStore}
		})
	}
}

func dropEmptyResourceGaps(token *models.RefreshToken) {
	if len(token.AuthorizedResourceGaps) == 0 {
		token.AuthorizedResourceGaps = nil
	}
}

// addEmptyResourceGaps stores nil as the empty list, as a column that must not
// be null does.
func addEmptyResourceGaps(token *models.RefreshToken) {
	if token.AuthorizedResourceGaps == nil {
		token.AuthorizedResourceGaps = []string{}
	}
}

func dropAccessTokenAudiences(token *models.RefreshToken) {
	for _, access := range token.AccessTokens {
		access.Audiences = nil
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
	{name: "reference-backchannel-with-may", run: func(t *testing.T) {
		RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore { return newFakeBackchannelStore() }, WithMay(true))
	}},
	{name: "reference-persisted-grant", run: func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore { return newFakePersistedGrantStore() })
	}},
	{name: "reference-persisted-grant-with-may", run: func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore { return newFakePersistedGrantStore() }, WithMay(true))
	}},

	{name: "reference-reference-token", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore { return newFakeReferenceTokenStore() })
	}},
	{name: "reference-reference-token-with-may", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore { return newFakeReferenceTokenStore() }, WithMay(true))
	}},
	{name: "reference-user-consent", run: func(t *testing.T) {
		RunUserConsentStoreSuite(t, func() storage.UserConsentStore { return newFakeUserConsentStore() })
	}},
	{name: "reference-user-consent-with-may", run: func(t *testing.T) {
		RunUserConsentStoreSuite(t, func() storage.UserConsentStore { return newFakeUserConsentStore() }, WithMay(true))
	}},

	// The suites of the other packages, for the test of the storage guide.
	{name: "reference-session-with-may", run: func(t *testing.T) {
		sessiontest.RunSessionStoreSuite(t, func() session.Store { return session.NewMemoryStore(fixedClock{}) }, sessiontest.WithMay(true))
	}},
	{name: "reference-signing-key-with-may", run: func(t *testing.T) {
		keymgmttest.RunRecordStoreSuite(t, func() keymgmt.RecordStore { return keymgmt.NewMemoryRecordStore() }, keymgmttest.WithMay(true))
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
	}, true), rejectedBy: []string{"AccessTokenAndProofBindingRoundTrip", "AccessTokenAudiencesRoundTrip", "AccessTokenClaimsRoundTrip"}},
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
	// A refresh token double that reads an empty resource list back as nil.
	{name: "refresh-drops-empty-resource-restriction", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: dropEmptyResourceGaps, onStore: true}
		}, WithMay(true))
	}, rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	{name: "refresh-drops-empty-resource-restriction-on-update", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: dropEmptyResourceGaps}
		}, WithMay(true))
	}, rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	{name: "refresh-drops-empty-resource-restriction-on-store", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore { return newStoreLossyRefreshTokenStore(dropEmptyResourceGaps) }, WithMay(true))
	}, rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	// The reverse: nil becomes the empty list, on both writes, only on the store
	// or only on the update.
	{name: "refresh-stores-nil-resource-restriction-as-empty", run: flawedRefresh(addEmptyResourceGaps, true), rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	{name: "refresh-stores-nil-resource-restriction-as-empty-on-store", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore { return newStoreLossyRefreshTokenStore(addEmptyResourceGaps) })
	}, rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	{name: "refresh-stores-nil-resource-restriction-as-empty-on-update", run: flawedRefresh(addEmptyResourceGaps, false), rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	// The case is not optional: such a double fails without the MAY cases too.
	{name: "refresh-drops-empty-resource-restriction-without-may", run: flawedRefresh(dropEmptyResourceGaps, true), rejectedBy: []string{"EmptyResourceRestrictionRoundTrips"}},
	// A refresh token double that loses the audiences of the saved access
	// tokens, on both writes, only on the store or only on the update.
	{name: "refresh-drops-access-token-audiences", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: dropAccessTokenAudiences, onStore: true}
		}, WithMay(true))
	}, rejectedBy: []string{"AccessTokenAudiencesRoundTrip"}},
	{name: "refresh-drops-access-token-audiences-on-store", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore { return newStoreLossyRefreshTokenStore(dropAccessTokenAudiences) }, WithMay(true))
	}, rejectedBy: []string{"AccessTokenAudiencesRoundTrip"}},
	{name: "refresh-drops-access-token-audiences-on-update", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: dropAccessTokenAudiences}
		}, WithMay(true))
	}, rejectedBy: []string{"AccessTokenAudiencesRoundTrip"}},
	{name: "refresh-drops-access-token-audiences-without-may", run: flawedRefresh(dropAccessTokenAudiences, true), rejectedBy: []string{"AccessTokenAudiencesRoundTrip"}},
	{name: "refresh-drops-access-token-audiences-on-store-without-may", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore { return newStoreLossyRefreshTokenStore(dropAccessTokenAudiences) })
	}, rejectedBy: []string{"AccessTokenAudiencesRoundTrip"}},
	{name: "refresh-drops-access-token-audiences-on-update-without-may", run: flawedRefresh(dropAccessTokenAudiences, false), rejectedBy: []string{"AccessTokenAudiencesRoundTrip"}},
	// Refresh token doubles whose update of a missing handle is wrong.
	{name: "refresh-update-upserts-missing-handle", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &upsertingRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"UpdateMissingHandleNotFound", "RemoveBySubjectIsolated"}},
	{name: "refresh-update-missing-returns-opaque-error", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &opaqueMissingRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"UpdateMissingHandleNotFound", "RemoveBySubjectIsolated"}},
	{name: "refresh-update-missing-returns-version-conflict", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &conflictMissingRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore()}
		})
	}, rejectedBy: []string{"UpdateMissingHandleNotFound", "RemoveBySubjectIsolated"}},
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
	}), rejectedBy: []string{"RemoveAllByClientOnly", "RemoveAllBySubjectAndClient", "ClientMatchIsExact"}},
	{name: "persisted-grant-removal-ignores-session-id", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &ignoringFilterPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), ignore: func(f *storage.PersistedGrantFilter) {
			f.SessionId = ""
		}}
	}), rejectedBy: []string{"RemoveAllBySessionOnly"}},
	{name: "persisted-grant-removal-binds-unset-session-id-as-empty", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &emptySessionBindingPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllRevokesByFilter", "RemoveAllByClientOnly", "RemoveAllBySubjectOnly", "RemoveAllBySubjectAndClient"}},
	{name: "persisted-grant-removal-validates-like-before-0-8-0", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &legacyValidatePersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllByClientOnly"}},
	{name: "persisted-grant-removal-removes-everything", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &removeEverythingPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllRevokesByFilter", "RemoveAllByClientOnly", "RemoveAllBySessionOnly", "RemoveAllBySubjectOnly", "RemoveAllBySubjectAndClient", "SubjectMatchIsExact", "ClientMatchIsExact"}},
	{name: "persisted-grant-removal-ignores-subject-id", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &ignoringFilterPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), ignore: func(f *storage.PersistedGrantFilter) {
			f.SubjectId = ""
		}}
	}), rejectedBy: []string{"RemoveAllBySubjectOnly", "RemoveAllBySubjectAndClient", "SubjectMatchIsExact"}},
	{name: "persisted-grant-removal-binds-unset-client-id-as-empty", run: flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &emptyClientBindingPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
	}), rejectedBy: []string{"RemoveAllBySessionOnly", "RemoveAllBySubjectOnly", "SubjectMatchIsExact"}},
	{name: "persisted-grant-removal-ignores-case-of-subject", run: flawedPersistedGrantOwners(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "persisted-grant-removal-ignores-trailing-spaces-of-subject", run: flawedPersistedGrantOwners(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "persisted-grant-removal-ignores-case-of-client", run: flawedPersistedGrantOwners(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "persisted-grant-removal-ignores-trailing-spaces-of-client", run: flawedPersistedGrantOwners(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},

	// Doubles whose removals by subject are wrong, for every family.
	{name: "authorization-code-subject-removal-ignores-subject", run: flawedCodeSubjects(ignoresSubject), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "SubjectMatchIsExact"}},
	{name: "authorization-code-subject-removal-ignores-client", run: flawedCodeSubjects(ignoresClient), rejectedBy: []string{"RemoveBySubjectAndClientIsolated", "ClientMatchIsExact"}},
	{name: "authorization-code-subject-removal-matches-empty-fields", run: flawedCodeSubjects(matchesEmptyFields), rejectedBy: []string{"ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "authorization-code-subject-removal-ignores-case", run: flawedCodeSubjects(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "authorization-code-subject-removal-ignores-trailing-spaces", run: flawedCodeSubjects(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "authorization-code-subject-removal-ignores-case-of-client", run: flawedCodeSubjects(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "authorization-code-subject-removal-ignores-trailing-spaces-of-client", run: flawedCodeSubjects(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "refresh-subject-removal-ignores-subject", run: flawedRefreshSubjects(ignoresSubject), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "SubjectMatchIsExact"}},
	{name: "refresh-subject-removal-ignores-client", run: flawedRefreshSubjects(ignoresClient), rejectedBy: []string{"RemoveBySubjectAndClientIsolated", "ClientMatchIsExact"}},
	{name: "refresh-subject-removal-matches-empty-fields", run: flawedRefreshSubjects(matchesEmptyFields), rejectedBy: []string{"ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "refresh-subject-removal-ignores-case", run: flawedRefreshSubjects(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "refresh-subject-removal-ignores-trailing-spaces", run: flawedRefreshSubjects(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "refresh-subject-removal-ignores-case-of-client", run: flawedRefreshSubjects(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "refresh-subject-removal-ignores-trailing-spaces-of-client", run: flawedRefreshSubjects(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "device-subject-removal-ignores-subject", run: flawedDeviceSubjects(ignoresSubject), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "SubjectMatchIsExact"}},
	{name: "device-subject-removal-ignores-client", run: flawedDeviceSubjects(ignoresClient), rejectedBy: []string{"RemoveBySubjectAndClientIsolated", "ClientMatchIsExact"}},
	{name: "device-subject-removal-matches-empty-fields", run: flawedDeviceSubjects(matchesEmptyFields), rejectedBy: []string{"ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "device-subject-removal-ignores-case", run: flawedDeviceSubjects(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "device-subject-removal-ignores-trailing-spaces", run: flawedDeviceSubjects(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "device-subject-removal-ignores-case-of-client", run: flawedDeviceSubjects(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "device-subject-removal-ignores-trailing-spaces-of-client", run: flawedDeviceSubjects(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "reference-subject-removal-ignores-subject", run: flawedReferenceSubjects(ignoresSubject), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "SubjectMatchIsExact", "RemoveBySubjectUsesFirstSubject", "RemoveReferenceTokensRevokesPair"}},
	{name: "reference-subject-removal-ignores-client", run: flawedReferenceSubjects(ignoresClient), rejectedBy: []string{"RemoveBySubjectAndClientIsolated", "ClientMatchIsExact"}},
	{name: "reference-subject-removal-matches-empty-fields", run: flawedReferenceSubjects(matchesEmptyFields), rejectedBy: []string{"ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "reference-subject-removal-ignores-case", run: flawedReferenceSubjects(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "reference-subject-removal-ignores-trailing-spaces", run: flawedReferenceSubjects(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "reference-subject-removal-ignores-case-of-client", run: flawedReferenceSubjects(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "reference-subject-removal-ignores-trailing-spaces-of-client", run: flawedReferenceSubjects(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "consent-subject-removal-ignores-subject", run: flawedConsentSubjects(ignoresSubject), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "SubjectMatchIsExact"}},
	{name: "consent-subject-removal-ignores-client", run: flawedConsentSubjects(ignoresClient), rejectedBy: []string{"RemoveBySubjectAndClientIsolated", "ClientMatchIsExact"}},
	{name: "consent-subject-removal-matches-empty-fields", run: flawedConsentSubjects(matchesEmptyFields), rejectedBy: []string{"ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "consent-subject-removal-ignores-case", run: flawedConsentSubjects(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "consent-subject-removal-ignores-trailing-spaces", run: flawedConsentSubjects(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "consent-subject-removal-ignores-case-of-client", run: flawedConsentSubjects(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "consent-subject-removal-ignores-trailing-spaces-of-client", run: flawedConsentSubjects(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "backchannel-subject-removal-ignores-subject", run: flawedBackchannelSubjects(ignoresSubject), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "RemoveBySubjectUsesPrincipal", "SubjectMatchIsExact"}},
	{name: "backchannel-subject-removal-ignores-client", run: flawedBackchannelSubjects(ignoresClient), rejectedBy: []string{"RemoveBySubjectAndClientIsolated", "ClientMatchIsExact"}},
	{name: "backchannel-subject-removal-matches-empty-fields", run: flawedBackchannelSubjects(matchesEmptyFields), rejectedBy: []string{"ScopedRemoveEmptyArgumentMatchesNothing"}},
	{name: "backchannel-subject-removal-ignores-case", run: flawedBackchannelSubjects(ignoresCase), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "backchannel-subject-removal-ignores-trailing-spaces", run: flawedBackchannelSubjects(ignoresTrailingSpaces), rejectedBy: []string{"SubjectMatchIsExact"}},
	{name: "backchannel-subject-removal-ignores-case-of-client", run: flawedBackchannelSubjects(ignoresCaseOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "backchannel-subject-removal-ignores-trailing-spaces-of-client", run: flawedBackchannelSubjects(ignoresTrailingSpacesOfClient), rejectedBy: []string{"ClientMatchIsExact"}},
	{name: "backchannel-subject-removal-matches-the-hint-field", run: flawedBackchannelRemoval(ownedByHintField), rejectedBy: []string{"RemoveBySubjectUsesPrincipal"}},
	{name: "backchannel-subject-removal-needs-single-subject", run: flawedBackchannelRemoval(ownedBySingleSubject), rejectedBy: []string{"RemoveBySubjectUsesPrincipal"}},
	{name: "backchannel-subject-removal-takes-approved-only", run: flawedBackchannelRemoval(ownedAndApproved), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated"}},
	{name: "backchannel-subject-removal-ignores-later-subject", run: flawedBackchannel(func() storage.BackchannelAuthenticationRequestStore {
		return newStoredSubjectBackchannelStore()
	}), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated", "RemoveBySubjectUsesPrincipal"}},
	{name: "backchannel-subject-removal-find-then-remove", run: func(t *testing.T) {
		RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore {
			return &findThenRemoveBySubjectBackchannelStore{fakeBackchannelStore: newFakeBackchannelStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"UpdateDoesNotRestoreRemoved"}},
	{name: "backchannel-update-restores-removed", run: func(t *testing.T) {
		RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore {
			return newRestoringBackchannelStore()
		}, WithMay(true))
	}, rejectedBy: []string{"ConcurrentUpdatesExactlyOnce"}, rejectedByMay: []string{"UpdateDoesNotRestoreRemoved"}},
	{name: "authorization-code-subject-removal-find-then-remove", run: func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
			return &findThenRemoveBySubjectCodeStore{fakeAuthorizationCodeStore: newFakeAuthorizationCodeStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"TakeAndRemoveBySubjectExclusive"}},
	{name: "device-subject-removal-find-then-remove", run: func(t *testing.T) {
		RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore {
			return &findThenRemoveBySubjectDeviceStore{fakeDeviceFlowStore: newFakeDeviceFlowStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"TakeAndRemoveBySubjectExclusive"}},
	{name: "device-subject-removal-ignores-approval-subject", run: flawedDevices(func() storage.DeviceFlowStore {
		return newStoredSubjectDeviceFlowStore()
	}), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated"}},
	{name: "device-subject-removal-keeps-user-code", run: flawedDevices(func() storage.DeviceFlowStore {
		return &userCodeKeepingDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore(), orphans: map[string]models.DeviceCode{}}
	}), rejectedBy: []string{"RemoveBySubjectIsolated", "RemoveBySubjectAndClientIsolated"}},
	{name: "reference-subject-removal-needs-single-subject", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			return &singleSubjectReferenceTokenStore{fakeReferenceTokenStore: newFakeReferenceTokenStore()}
		})
	}, rejectedBy: []string{"RemoveBySubjectUsesFirstSubject"}},
	// A reference token double that loses the audiences.
	{name: "reference-drops-audiences", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			return &audienceLosingReferenceTokenStore{fakeReferenceTokenStore: newFakeReferenceTokenStore()}
		}, WithMay(true))
	}, rejectedBy: []string{"AudiencesRoundTrip"}},
	{name: "reference-drops-audiences-without-may", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			return &audienceLosingReferenceTokenStore{fakeReferenceTokenStore: newFakeReferenceTokenStore()}
		})
	}, rejectedBy: []string{"AudiencesRoundTrip"}},

	// A refresh token double that lets two updates through late in the run.
	{name: "refresh-check-then-write-in-a-later-round", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			store := newCheckThenWriteRefreshTokenStore()
			store.only = "handle-190"
			return store
		})
	}, rejectedBy: []string{"ConcurrentUpdateSucceedsOnce"}},
	// Doubles that keep and return the pointer the caller gave them.
	{name: "authorization-code-shares-records", run: func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
			return &sharingAuthorizationCodeStore{newFakeAuthorizationCodeStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"ReturnedCopyIsolated"}},
	{name: "refresh-shares-records", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &sharingRefreshTokenStore{newFakeRefreshTokenStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"ReturnedCopyIsolated"}},
	{name: "reference-shares-records", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			return &sharingReferenceTokenStore{newFakeReferenceTokenStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"ReturnedCopyIsolated"}},
	// Doubles that read large integers back rounded.
	{name: "refresh-rounds-large-integers", run: func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			store := newFakeRefreshTokenStore()
			store.medium.flaw = func(op string, record any) {
				if op == opRead {
					for _, access := range record.(*models.RefreshToken).AccessTokens {
						roundIntegers(access.Claims)
					}
				}
			}
			return store
		}, WithMay(true))
	}, rejectedByMay: []string{"LargeIntegerClaimsRoundTrip"}},
	{name: "reference-rounds-large-integers", run: func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			store := newFakeReferenceTokenStore()
			store.medium.flaw = func(op string, record any) {
				if op == opRead {
					roundIntegers(record.(*models.Token).Claims)
				}
			}
			return store
		}, WithMay(true))
	}, rejectedByMay: []string{"LargeIntegerClaimsRoundTrip"}},
	// Persisted grant doubles that ignore the types of a filter that also
	// names a session and a list of clients, on a query or on a removal.
	{name: "persisted-grant-query-ignores-types-in-one-combination", run: func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore {
			return &combinationPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), onQuery: true}
		}, WithMay(true))
	}, rejectedByMay: []string{"EveryFilterCombinationMatchesExactly"}},
	{name: "persisted-grant-removal-ignores-types-in-one-combination", run: func(t *testing.T) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore {
			return &combinationPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore()}
		}, WithMay(true))
	}, rejectedByMay: []string{"EveryFilterCombinationMatchesExactly"}},
}

// TestDoubleRunsSuite is the child entry. Run normally it does nothing; with
// doubleEnv set it runs the suite against the named double.
func TestDoubleRunsSuite(t *testing.T) {
	name := os.Getenv(doubleEnv)
	if name == "" {
		return
	}
	for _, double := range slices.Concat(suiteDoubles, nilRecordDoubles) {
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

// failedCases returns the sorted names of the cases the child's verbose
// output reports as failed in lines that start with prefix.
func failedCases(output, prefix string) []string {
	var names []string
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), prefix)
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
			if len(double.rejectedBy)+len(double.rejectedByMay) == 0 {
				if failed {
					t.Fatalf("the suite rejected %s; child output:\n%s", double.name, output)
				}
				return
			}
			if !failed {
				t.Fatalf("the suite accepted %s; child output:\n%s", double.name, output)
			}
			for prefix, listed := range map[string][]string{failedMustPrefix: double.rejectedBy, failedMayPrefix: double.rejectedByMay} {
				want := slices.Clone(listed)
				slices.Sort(want)
				if got := failedCases(output, prefix); !slices.Equal(got, want) {
					t.Fatalf("cases of %s failing with %q = %v, want %v; child output:\n%s", double.name, prefix, got, want, output)
				}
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

// storeLossyRefreshTokenStore applies flaw to every token it is given to
// store, and updates tokens as they are.
type storeLossyRefreshTokenStore struct {
	*lossyRefreshTokenStore
}

func newStoreLossyRefreshTokenStore(flaw func(*models.RefreshToken)) *storeLossyRefreshTokenStore {
	return &storeLossyRefreshTokenStore{&lossyRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), flaw: flaw, onStore: true}}
}

func (s *storeLossyRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	return s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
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
	only      string // the one handle the defect applies to, or empty for all
	barrierMu sync.Mutex
	readers   int
	released  chan struct{}
}

func newCheckThenWriteRefreshTokenStore() *checkThenWriteRefreshTokenStore {
	return &checkThenWriteRefreshTokenStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), released: make(chan struct{})}
}

func (s *checkThenWriteRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	if s.only != "" && s.only != handle {
		return s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion)
	}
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

// flawedOwnerPersistedGrantStore applies matches to the subject and client of
// a filter that sets a subject, the way a column with a lenient collation
// would compare them.
type flawedOwnerPersistedGrantStore struct {
	*fakePersistedGrantStore
	matches ownerMatch
}

func flawedPersistedGrantOwners(matches ownerMatch) func(t *testing.T) {
	return flawedPersistedGrants(func() storage.PersistedGrantStore {
		return &flawedOwnerPersistedGrantStore{fakePersistedGrantStore: newFakePersistedGrantStore(), matches: matches}
	})
}

func (s *flawedOwnerPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if filter.SubjectId == "" {
		return s.fakePersistedGrantStore.RemoveAll(ctx, filter)
	}
	wanted := grantOwner{subjectId: filter.SubjectId, clientId: filter.ClientId, anyClient: filter.ClientId == ""}
	rest := *filter
	rest.SubjectId, rest.ClientId = "", ""
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, row := range s.rows {
		if s.matches(grantOwner{subjectId: row.SubjectId, clientId: row.ClientId}, wanted) && fakeGrantMatches(&rest, &row) {
			delete(s.rows, key)
		}
	}
	return nil
}

// grantOwner is the subject and client of a record, or those a removal by
// subject asks for. anyClient marks the removal for every client.
type grantOwner struct {
	subjectId, clientId string
	anyClient           bool
}

func (o grantOwner) complete() bool {
	return o.subjectId != "" && (o.anyClient || o.clientId != "")
}

func (o grantOwner) allowsClient(record grantOwner) bool {
	return o.anyClient || record.clientId == o.clientId
}

// ownerMatch decides whether a removal by subject takes a record. Each of
// the functions below carries one defect; the doubles apply it to both
// removals of a store.
type ownerMatch func(record, wanted grantOwner) bool

func ignoresSubject(record, wanted grantOwner) bool {
	return wanted.complete() && wanted.allowsClient(record)
}

func ignoresClient(record, wanted grantOwner) bool {
	return wanted.complete() && record.subjectId == wanted.subjectId
}

func matchesEmptyFields(record, wanted grantOwner) bool {
	return record.subjectId == wanted.subjectId && wanted.allowsClient(record)
}

func ignoresCase(record, wanted grantOwner) bool {
	return wanted.complete() && strings.EqualFold(record.subjectId, wanted.subjectId) && wanted.allowsClient(record)
}

func ignoresTrailingSpaces(record, wanted grantOwner) bool {
	return wanted.complete() && equalPadded(record.subjectId, wanted.subjectId) && wanted.allowsClient(record)
}

func ignoresCaseOfClient(record, wanted grantOwner) bool {
	return wanted.complete() && record.subjectId == wanted.subjectId &&
		(wanted.anyClient || strings.EqualFold(record.clientId, wanted.clientId))
}

func ignoresTrailingSpacesOfClient(record, wanted grantOwner) bool {
	return wanted.complete() && record.subjectId == wanted.subjectId &&
		(wanted.anyClient || equalPadded(record.clientId, wanted.clientId))
}

func equalPadded(a, b string) bool { return strings.TrimRight(a, " ") == strings.TrimRight(b, " ") }

type flawedSubjectCodeStore struct {
	*fakeAuthorizationCodeStore
	matches ownerMatch
}

func flawedCodeSubjects(matches ownerMatch) func(t *testing.T) {
	return func(t *testing.T) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
			return &flawedSubjectCodeStore{fakeAuthorizationCodeStore: newFakeAuthorizationCodeStore(), matches: matches}
		})
	}
}

func (s *flawedSubjectCodeStore) RemoveAuthorizationCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, anyClient: true}), nil
}

func (s *flawedSubjectCodeStore) RemoveAuthorizationCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, clientId: clientId}), nil
}

func (s *flawedSubjectCodeStore) removeOwned(wanted grantOwner) int {
	return s.removeWhere(func(code *models.AuthorizationCode) bool {
		return s.matches(grantOwner{subjectId: code.SubjectId(), clientId: code.ClientId}, wanted)
	})
}

type flawedSubjectRefreshStore struct {
	*fakeRefreshTokenStore
	matches ownerMatch
}

func flawedRefreshSubjects(matches ownerMatch) func(t *testing.T) {
	return func(t *testing.T) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			return &flawedSubjectRefreshStore{fakeRefreshTokenStore: newFakeRefreshTokenStore(), matches: matches}
		})
	}
}

func (s *flawedSubjectRefreshStore) RemoveRefreshTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, anyClient: true}), nil
}

func (s *flawedSubjectRefreshStore) RemoveRefreshTokensBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, clientId: clientId}), nil
}

func (s *flawedSubjectRefreshStore) removeOwned(wanted grantOwner) int {
	return s.removeWhere(func(token *models.RefreshToken) bool {
		return s.matches(grantOwner{subjectId: token.SubjectId(), clientId: token.ClientId}, wanted)
	})
}

type flawedSubjectDeviceStore struct {
	*fakeDeviceFlowStore
	matches ownerMatch
}

func flawedDeviceSubjects(matches ownerMatch) func(t *testing.T) {
	return flawedDevices(func() storage.DeviceFlowStore {
		return &flawedSubjectDeviceStore{fakeDeviceFlowStore: newFakeDeviceFlowStore(), matches: matches}
	})
}

func (s *flawedSubjectDeviceStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, anyClient: true}), nil
}

func (s *flawedSubjectDeviceStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, clientId: clientId}), nil
}

func (s *flawedSubjectDeviceStore) removeOwned(wanted grantOwner) int {
	return s.removeWhere(func(data *models.DeviceCode) bool {
		return s.matches(grantOwner{subjectId: data.SubjectId(), clientId: data.ClientId}, wanted)
	})
}

// flawedSubjectReferenceStore leaves the removal of a client's tokens without
// a subject to the fake: that one is right.
type flawedSubjectReferenceStore struct {
	*fakeReferenceTokenStore
	matches ownerMatch
}

func flawedReferenceSubjects(matches ownerMatch) func(t *testing.T) {
	return func(t *testing.T) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			return &flawedSubjectReferenceStore{fakeReferenceTokenStore: newFakeReferenceTokenStore(), matches: matches}
		})
	}
}

func (s *flawedSubjectReferenceStore) RemoveReferenceTokensBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, anyClient: true}), nil
}

func (s *flawedSubjectReferenceStore) RemoveReferenceTokens(ctx context.Context, subjectId, clientId string) error {
	if subjectId == "" {
		return s.fakeReferenceTokenStore.RemoveReferenceTokens(ctx, subjectId, clientId)
	}
	s.removeOwned(grantOwner{subjectId: subjectId, clientId: clientId})
	return nil
}

func (s *flawedSubjectReferenceStore) removeOwned(wanted grantOwner) int {
	return s.removeWhere(func(row fakeReferenceTokenRow) bool {
		return s.matches(grantOwner{subjectId: row.subjectId, clientId: row.clientId}, wanted)
	})
}

type flawedSubjectConsentStore struct {
	*fakeUserConsentStore
	matches ownerMatch
}

func flawedConsentSubjects(matches ownerMatch) func(t *testing.T) {
	return func(t *testing.T) {
		RunUserConsentStoreSuite(t, func() storage.UserConsentStore {
			return &flawedSubjectConsentStore{fakeUserConsentStore: newFakeUserConsentStore(), matches: matches}
		})
	}
}

func (s *flawedSubjectConsentStore) RemoveUserConsentsBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, anyClient: true}), nil
}

func (s *flawedSubjectConsentStore) RemoveUserConsent(ctx context.Context, subjectId, clientId string) error {
	s.removeOwned(grantOwner{subjectId: subjectId, clientId: clientId})
	return nil
}

func (s *flawedSubjectConsentStore) removeOwned(wanted grantOwner) int {
	return s.removeWhere(func(key fakeConsentKey, _ models.Consent) bool {
		return s.matches(grantOwner{subjectId: key.subjectId, clientId: key.clientId}, wanted)
	})
}

// flawedSubjectBackchannelStore removes by subject the requests that takes
// reports.
type flawedSubjectBackchannelStore struct {
	*fakeBackchannelStore
	takes func(request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool
}

func flawedBackchannelRemoval(takes func(request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool) func(t *testing.T) {
	return flawedBackchannel(func() storage.BackchannelAuthenticationRequestStore {
		return &flawedSubjectBackchannelStore{fakeBackchannelStore: newFakeBackchannelStore(), takes: takes}
	})
}

func flawedBackchannelSubjects(matches ownerMatch) func(t *testing.T) {
	return flawedBackchannelRemoval(func(request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool {
		return matches(grantOwner{subjectId: request.GrantSubjectId(), clientId: request.ClientId}, wanted)
	})
}

func (s *flawedSubjectBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, anyClient: true}), nil
}

func (s *flawedSubjectBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeOwned(grantOwner{subjectId: subjectId, clientId: clientId}), nil
}

func (s *flawedSubjectBackchannelStore) removeOwned(wanted grantOwner) int {
	return s.removeWhere(func(request *models.BackchannelAuthenticationRequest) bool { return s.takes(request, wanted) })
}

// ownedBy is the right comparison for a request whose user is subjectId. Each
// of the functions after it carries one defect of its own.
func ownedBy(subjectId string, request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool {
	return wanted.complete() && subjectId == wanted.subjectId && wanted.allowsClient(grantOwner{clientId: request.ClientId})
}

func ownedByHintField(request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool {
	return ownedBy(request.SubjectId, request, wanted)
}

func ownedBySingleSubject(request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool {
	return len(request.Subject.FindAll("sub")) == 1 && ownedBy(request.GrantSubjectId(), request, wanted)
}

func ownedAndApproved(request *models.BackchannelAuthenticationRequest, wanted grantOwner) bool {
	return request.Status == models.BackchannelAuthenticationRequestStatusApproved && ownedBy(request.GrantSubjectId(), request, wanted)
}

// storedSubjectBackchannelStore fills its subject column when a request is
// stored and never again, missing the user a later update writes.
type storedSubjectBackchannelStore struct {
	*fakeBackchannelStore
	noteMu    sync.Mutex
	subjectOf map[string]grantOwner // by request id
}

func newStoredSubjectBackchannelStore() *storedSubjectBackchannelStore {
	return &storedSubjectBackchannelStore{fakeBackchannelStore: newFakeBackchannelStore(), subjectOf: map[string]grantOwner{}}
}

func (s *storedSubjectBackchannelStore) StoreBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest) error {
	if err := s.fakeBackchannelStore.StoreBackchannelAuthenticationRequest(ctx, requestID, data); err != nil {
		return err
	}
	s.noteMu.Lock()
	defer s.noteMu.Unlock()
	s.subjectOf[requestID] = grantOwner{subjectId: data.GrantSubjectId(), clientId: data.ClientId}
	return nil
}

func (s *storedSubjectBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeNoted(ctx, grantOwner{subjectId: subjectId, anyClient: true})
}

func (s *storedSubjectBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeNoted(ctx, grantOwner{subjectId: subjectId, clientId: clientId})
}

func (s *storedSubjectBackchannelStore) removeNoted(ctx context.Context, wanted grantOwner) (int, error) {
	if !wanted.complete() {
		return 0, nil
	}
	s.noteMu.Lock()
	defer s.noteMu.Unlock()
	count := 0
	for requestID, noted := range s.subjectOf {
		if noted.subjectId != wanted.subjectId || !wanted.allowsClient(noted) {
			continue
		}
		delete(s.subjectOf, requestID)
		if err := s.RemoveBackchannelAuthenticationRequest(ctx, requestID); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// storedSubjectDeviceFlowStore notes the subject a record carries when it is
// stored and removes by that note only, missing the subject written when the
// flow is approved.
type storedSubjectDeviceFlowStore struct {
	*fakeDeviceFlowStore
	noteMu    sync.Mutex
	subjectOf map[string]grantOwner // by device code
}

func newStoredSubjectDeviceFlowStore() *storedSubjectDeviceFlowStore {
	return &storedSubjectDeviceFlowStore{fakeDeviceFlowStore: newFakeDeviceFlowStore(), subjectOf: map[string]grantOwner{}}
}

func (s *storedSubjectDeviceFlowStore) StoreDeviceAuthorization(ctx context.Context, deviceCode string, userCode string, data *models.DeviceCode) error {
	if err := s.fakeDeviceFlowStore.StoreDeviceAuthorization(ctx, deviceCode, userCode, data); err != nil {
		return err
	}
	s.noteMu.Lock()
	defer s.noteMu.Unlock()
	s.subjectOf[deviceCode] = grantOwner{subjectId: data.SubjectId(), clientId: data.ClientId}
	return nil
}

func (s *storedSubjectDeviceFlowStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeNoted(ctx, grantOwner{subjectId: subjectId, anyClient: true})
}

func (s *storedSubjectDeviceFlowStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeNoted(ctx, grantOwner{subjectId: subjectId, clientId: clientId})
}

func (s *storedSubjectDeviceFlowStore) removeNoted(ctx context.Context, wanted grantOwner) (int, error) {
	if !wanted.complete() {
		return 0, nil
	}
	s.noteMu.Lock()
	defer s.noteMu.Unlock()
	count := 0
	for deviceCode, noted := range s.subjectOf {
		if noted.subjectId != wanted.subjectId || !wanted.allowsClient(noted) {
			continue
		}
		delete(s.subjectOf, deviceCode)
		if err := s.RemoveByDeviceCode(ctx, deviceCode); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// userCodeKeepingDeviceFlowStore removes the device codes of a subject and
// leaves their user codes behind.
type userCodeKeepingDeviceFlowStore struct {
	*fakeDeviceFlowStore
	orphanMu sync.Mutex
	orphans  map[string]models.DeviceCode // by user code
}

func (s *userCodeKeepingDeviceFlowStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	s.keepUserCodes(grantOwner{subjectId: subjectId, anyClient: true})
	return s.fakeDeviceFlowStore.RemoveDeviceCodesBySubject(ctx, subjectId)
}

func (s *userCodeKeepingDeviceFlowStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	s.keepUserCodes(grantOwner{subjectId: subjectId, clientId: clientId})
	return s.fakeDeviceFlowStore.RemoveDeviceCodesBySubjectAndClient(ctx, subjectId, clientId)
}

func (s *userCodeKeepingDeviceFlowStore) keepUserCodes(wanted grantOwner) {
	if !wanted.complete() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.orphanMu.Lock()
	defer s.orphanMu.Unlock()
	for _, row := range s.rows {
		if row.data.SubjectId() == wanted.subjectId && wanted.allowsClient(grantOwner{clientId: row.data.ClientId}) {
			s.orphans[row.userCode] = row.data
		}
	}
}

func (s *userCodeKeepingDeviceFlowStore) FindByUserCode(ctx context.Context, userCode string) (*models.DeviceCode, error) {
	s.orphanMu.Lock()
	orphan, ok := s.orphans[userCode]
	s.orphanMu.Unlock()
	if ok {
		return &orphan, nil
	}
	return s.fakeDeviceFlowStore.FindByUserCode(ctx, userCode)
}

// singleSubjectReferenceTokenStore fills its subject column with
// Token.SubjectId, which is empty for a token with several sub claims, so
// neither removal by subject finds such a token.
type singleSubjectReferenceTokenStore struct {
	*fakeReferenceTokenStore
}

func (s *singleSubjectReferenceTokenStore) StoreReferenceToken(ctx context.Context, handle string, token *models.Token) error {
	if err := s.fakeReferenceTokenStore.StoreReferenceToken(ctx, handle, token); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.rows[handle]
	row.subjectId = token.SubjectId()
	s.rows[handle] = row
	return nil
}

// audienceLosingReferenceTokenStore stores every token without its audiences.
type audienceLosingReferenceTokenStore struct {
	*fakeReferenceTokenStore
}

func (s *audienceLosingReferenceTokenStore) StoreReferenceToken(ctx context.Context, handle string, token *models.Token) error {
	lossy := *token
	lossy.Audiences = nil
	return s.fakeReferenceTokenStore.StoreReferenceToken(ctx, handle, &lossy)
}

// findThenRemoveBySubjectCodeStore looks the codes of a subject up, lets other
// callers run, and then deletes them, counting those it found.
type findThenRemoveBySubjectCodeStore struct {
	*fakeAuthorizationCodeStore
}

func (s *findThenRemoveBySubjectCodeStore) RemoveAuthorizationCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeFound(ctx, grantOwner{subjectId: subjectId, anyClient: true})
}

func (s *findThenRemoveBySubjectCodeStore) RemoveAuthorizationCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeFound(ctx, grantOwner{subjectId: subjectId, clientId: clientId})
}

func (s *findThenRemoveBySubjectCodeStore) removeFound(ctx context.Context, wanted grantOwner) (int, error) {
	var found []string
	s.mu.Lock()
	for handle, code := range s.items {
		if wanted.complete() && code.SubjectId() == wanted.subjectId && wanted.allowsClient(grantOwner{clientId: code.ClientId}) {
			found = append(found, handle)
		}
	}
	s.mu.Unlock()
	runtime.Gosched()
	for _, handle := range found {
		if err := s.RemoveAuthorizationCode(ctx, handle); err != nil {
			return 0, err
		}
	}
	return len(found), nil
}

// findThenRemoveBySubjectDeviceStore is the same for device-flow records.
type findThenRemoveBySubjectDeviceStore struct {
	*fakeDeviceFlowStore
}

func (s *findThenRemoveBySubjectDeviceStore) RemoveDeviceCodesBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeFound(ctx, grantOwner{subjectId: subjectId, anyClient: true})
}

func (s *findThenRemoveBySubjectDeviceStore) RemoveDeviceCodesBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeFound(ctx, grantOwner{subjectId: subjectId, clientId: clientId})
}

func (s *findThenRemoveBySubjectDeviceStore) removeFound(ctx context.Context, wanted grantOwner) (int, error) {
	var found []string
	s.mu.Lock()
	for deviceCode, row := range s.rows {
		if wanted.complete() && row.data.SubjectId() == wanted.subjectId && wanted.allowsClient(grantOwner{clientId: row.data.ClientId}) {
			found = append(found, deviceCode)
		}
	}
	s.mu.Unlock()
	runtime.Gosched()
	for _, deviceCode := range found {
		if err := s.RemoveByDeviceCode(ctx, deviceCode); err != nil {
			return 0, err
		}
	}
	return len(found), nil
}

// findThenRemoveBySubjectBackchannelStore is the same for CIBA requests.
type findThenRemoveBySubjectBackchannelStore struct {
	*fakeBackchannelStore
}

func (s *findThenRemoveBySubjectBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.removeFound(ctx, grantOwner{subjectId: subjectId, anyClient: true})
}

func (s *findThenRemoveBySubjectBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.removeFound(ctx, grantOwner{subjectId: subjectId, clientId: clientId})
}

func (s *findThenRemoveBySubjectBackchannelStore) removeFound(ctx context.Context, wanted grantOwner) (int, error) {
	var found []string
	s.mu.Lock()
	for requestID, row := range s.rows {
		if ownedBy(row.GrantSubjectId(), &row, wanted) {
			found = append(found, requestID)
		}
	}
	s.mu.Unlock()
	runtime.Gosched()
	for _, requestID := range found {
		if err := s.RemoveBackchannelAuthenticationRequest(ctx, requestID); err != nil {
			return 0, err
		}
	}
	return len(found), nil
}

// restoringBackchannelStore compares the version of a request and writes it in
// two steps, as an adapter that reads the version and then upserts would. In
// between it waits for a removal by subject to take something, but not for
// long, so that a removal running at the same time falls between the steps and
// the write brings the removed request back.
type restoringBackchannelStore struct {
	*fakeBackchannelStore
	removedMu sync.Mutex
	removed   chan struct{} // closed and replaced by a removal that took something
}

func newRestoringBackchannelStore() *restoringBackchannelStore {
	return &restoringBackchannelStore{fakeBackchannelStore: newFakeBackchannelStore(), removed: make(chan struct{})}
}

func (s *restoringBackchannelStore) nextRemoval() <-chan struct{} {
	s.removedMu.Lock()
	defer s.removedMu.Unlock()
	return s.removed
}

func (s *restoringBackchannelStore) announce(count int, err error) (int, error) {
	if count > 0 {
		s.removedMu.Lock()
		defer s.removedMu.Unlock()
		close(s.removed)
		s.removed = make(chan struct{})
	}
	return count, err
}

func (s *restoringBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubject(ctx context.Context, subjectId string) (int, error) {
	return s.announce(s.fakeBackchannelStore.RemoveBackchannelAuthenticationRequestsBySubject(ctx, subjectId))
}

func (s *restoringBackchannelStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx context.Context, subjectId, clientId string) (int, error) {
	return s.announce(s.fakeBackchannelStore.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(ctx, subjectId, clientId))
}

func (s *restoringBackchannelStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *models.BackchannelAuthenticationRequest, expectedVersion int) error {
	removal := s.nextRemoval()
	row, err := s.FindBackchannelAuthenticationRequest(ctx, requestID)
	if err != nil {
		return err
	}
	if row.Version != expectedVersion {
		return storage.ErrVersionConflict
	}
	select {
	case <-removal:
	case <-time.After(20 * time.Millisecond):
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data.Version = expectedVersion + 1
	s.rows[requestID] = *data
	return nil
}

// sharingAuthorizationCodeStore keeps the code it is given and returns it.
type sharingAuthorizationCodeStore struct {
	*fakeAuthorizationCodeStore
}

func (s *sharingAuthorizationCodeStore) StoreAuthorizationCode(ctx context.Context, handle string, code *models.AuthorizationCode) error {
	if err := s.fakeAuthorizationCodeStore.StoreAuthorizationCode(ctx, handle, code); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[handle] = code
	return nil
}

func (s *sharingAuthorizationCodeStore) GetAuthorizationCode(ctx context.Context, handle string) (*models.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if code, ok := s.items[handle]; ok {
		return code, nil
	}
	return nil, storage.ErrNotFound
}

// sharingRefreshTokenStore copies the token itself and shares what it holds.
type sharingRefreshTokenStore struct {
	*fakeRefreshTokenStore
}

func (s *sharingRefreshTokenStore) StoreRefreshToken(ctx context.Context, handle string, token *models.RefreshToken) error {
	if err := s.fakeRefreshTokenStore.StoreRefreshToken(ctx, handle, token); err != nil {
		return err
	}
	s.share(handle, token)
	return nil
}

func (s *sharingRefreshTokenStore) UpdateRefreshToken(ctx context.Context, handle string, token *models.RefreshToken, expectedVersion int) error {
	if err := s.fakeRefreshTokenStore.UpdateRefreshToken(ctx, handle, token, expectedVersion); err != nil {
		return err
	}
	s.share(handle, token)
	return nil
}

func (s *sharingRefreshTokenStore) share(handle string, token *models.RefreshToken) {
	s.mu.Lock()
	defer s.mu.Unlock()
	shared := *token
	s.items[handle] = &shared
}

func (s *sharingRefreshTokenStore) GetRefreshToken(ctx context.Context, handle string) (*models.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.items[handle]
	if !ok {
		return nil, storage.ErrNotFound
	}
	shared := *token
	return &shared, nil
}

// sharingReferenceTokenStore does the same for reference tokens.
type sharingReferenceTokenStore struct {
	*fakeReferenceTokenStore
}

func (s *sharingReferenceTokenStore) StoreReferenceToken(ctx context.Context, handle string, token *models.Token) error {
	if err := s.fakeReferenceTokenStore.StoreReferenceToken(ctx, handle, token); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.rows[handle]
	row.token = *token
	s.rows[handle] = row
	return nil
}

func (s *sharingReferenceTokenStore) GetReferenceToken(ctx context.Context, handle string) (*models.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[handle]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return &row.token, nil
}

// roundIntegers decodes the values of list into any, as an adapter that does
// not use claims.Claim would.
func roundIntegers(list []*claims.Claim) {
	for _, claim := range list {
		data, err := json.Marshal(claim.Value)
		if err != nil {
			panic(err)
		}
		claim.Value = nil
		if err := json.Unmarshal(data, &claim.Value); err != nil {
			panic(err)
		}
	}
}

// combinationPersistedGrantStore ignores the types of a filter that names a
// session and a list of clients as well.
type combinationPersistedGrantStore struct {
	*fakePersistedGrantStore
	onQuery bool // the defect is in GetAll, otherwise in RemoveAll
}

func withoutTypesInCombination(filter *storage.PersistedGrantFilter) *storage.PersistedGrantFilter {
	narrowed := *filter
	if filter.SessionId != "" && len(filter.ClientIds) > 0 {
		narrowed.Types = nil
	}
	return &narrowed
}

func (s *combinationPersistedGrantStore) GetAll(ctx context.Context, filter *storage.PersistedGrantFilter) ([]*models.PersistedGrant, error) {
	if s.onQuery {
		filter = withoutTypesInCombination(filter)
	}
	return s.fakePersistedGrantStore.GetAll(ctx, filter)
}

func (s *combinationPersistedGrantStore) RemoveAll(ctx context.Context, filter *storage.PersistedGrantFilter) error {
	if !s.onQuery {
		filter = withoutTypesInCombination(filter)
	}
	return s.fakePersistedGrantStore.RemoveAll(ctx, filter)
}
