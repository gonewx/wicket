// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket/storage"
)

// nilRecordDoubles are stores that return nil without an error for a record
// they hold: from the first call of one operation on, or from a later one, so
// that the reads after the first are reached too.
var nilRecordDoubles = func() []suiteDouble {
	var doubles []suiteDouble
	add := func(family string, operations []string, run func(t *testing.T, medium func() fakeMedium)) {
		for _, operation := range operations {
			for after := range int64(3) {
				doubles = append(doubles, suiteDouble{
					name: fmt.Sprintf("%s-returns-nil-from-%s-after-%d", family, operation, after),
					run: func(t *testing.T) {
						run(t, func() fakeMedium {
							calls := new(atomic.Int64)
							return fakeMedium{missing: func(op string) bool { return op == operation && calls.Add(1) > after }}
						})
					},
				})
			}
		}
	}
	add("authorization-code", []string{opRead, opTake}, func(t *testing.T, medium func() fakeMedium) {
		RunAuthorizationCodeStoreSuite(t, func() storage.AuthorizationCodeStore {
			store := newFakeAuthorizationCodeStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("refresh-token", []string{opRead}, func(t *testing.T, medium func() fakeMedium) {
		RunRefreshTokenStoreSuite(t, func() storage.RefreshTokenStore {
			store := newFakeRefreshTokenStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("reference-token", []string{opRead}, func(t *testing.T, medium func() fakeMedium) {
		RunReferenceTokenStoreSuite(t, func() storage.ReferenceTokenStore {
			store := newFakeReferenceTokenStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("user-consent", []string{opRead, opList}, func(t *testing.T, medium func() fakeMedium) {
		RunUserConsentStoreSuite(t, func() storage.UserConsentStore {
			store := newFakeUserConsentStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("device-flow", []string{opRead, opTake}, func(t *testing.T, medium func() fakeMedium) {
		RunDeviceFlowStoreSuite(t, func() storage.DeviceFlowStore {
			store := newFakeDeviceFlowStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("backchannel", []string{opRead}, func(t *testing.T, medium func() fakeMedium) {
		RunBackchannelAuthenticationRequestStoreSuite(t, func() storage.BackchannelAuthenticationRequestStore {
			store := newFakeBackchannelStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("persisted-grant", []string{opRead, opList}, func(t *testing.T, medium func() fakeMedium) {
		RunPersistedGrantStoreSuite(t, func() storage.PersistedGrantStore {
			store := newFakePersistedGrantStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("client-registration", []string{opRead}, func(t *testing.T, medium func() fakeMedium) {
		RunClientRegistrationStoreSuite(t, func() storage.ClientRegistrationStore {
			store := newFakeClientRegistrationStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	add("pushed-authorization-request", []string{opRead, opTake}, func(t *testing.T, medium func() fakeMedium) {
		RunPushedAuthorizationRequestStoreSuite(t, func() storage.PushedAuthorizationRequestStore {
			store := newFakePushedAuthorizationRequestStore()
			store.medium = medium()
			return store
		}, WithMay(true))
	})
	return doubles
}()

// A store that returns nil without an error has to fail a case. A panic would
// end the run of every other case and hide which store and case it was.
func TestNilRecordsFailWithoutAPanic(t *testing.T) {
	t.Parallel()

	for _, double := range nilRecordDoubles {
		t.Run(double.name, func(t *testing.T) {
			t.Parallel()
			output, failed := runChildSuite(t, double.name)
			if at := strings.Index(output, "panic:"); at >= 0 {
				t.Fatalf("the suite panics on %s:\n%s", double.name, output[at:])
			}
			// Not every case reads twice, so a store that starts later may pass.
			if !failed && strings.HasSuffix(double.name, "-after-0") {
				t.Fatalf("the suite accepted %s", double.name)
			}
		})
	}
}
