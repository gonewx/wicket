// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package memory

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/storage/models"
)

// Removals by subject run beside each other and beside requests that store,
// read and take device codes. Every record goes to exactly one of the
// callers, and those of other users stay. The test only finds a race it
// provokes; run it with -race as well.
func TestDeviceFlowRemovalBySubjectRunsConcurrently(t *testing.T) {
	t.Parallel()
	const records, callers = 200, 8
	ctx := context.Background()
	deviceCode := func(subjectId string, i int) string { return fmt.Sprintf("device-%s-%d", subjectId, i) }
	store := NewMemoryDeviceFlowStore()
	add := func(subjectId string, i int) error {
		subject := claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
			claims.WithAuthenticationType("test"),
			claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue(subjectId))}),
		)))
		return store.StoreDeviceAuthorization(ctx, deviceCode(subjectId, i), fmt.Sprintf("user-%s-%d", subjectId, i),
			&models.DeviceCode{ClientId: "client-a", Subject: subject})
	}
	for i := range records {
		if err := add("alice", i); err != nil {
			t.Fatalf("store: %v", err)
		}
	}

	start := make(chan struct{})
	obtained := make([]int, 3*callers)
	errs := make([]error, 4*callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			<-start
			obtained[i], errs[i] = store.RemoveDeviceCodesBySubject(ctx, "alice")
		})
		wg.Go(func() {
			<-start
			obtained[callers+i], errs[callers+i] = store.RemoveDeviceCodesBySubjectAndClient(ctx, "alice", "client-a")
		})
		wg.Go(func() {
			<-start
			for j := i; j < records; j += callers {
				// A miss means that a removal obtained the record.
				if _, err := store.TakeByDeviceCode(ctx, deviceCode("alice", j)); err == nil {
					obtained[2*callers+i]++
				}
			}
		})
		wg.Go(func() {
			<-start
			for j := i; j < records; j += callers {
				if err := add("bob", j); err != nil {
					errs[3*callers+i] = err
				}
			}
		})
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	total := 0
	for _, n := range obtained {
		total += n
	}
	if total != records {
		t.Fatalf("takes and removals obtained %d records, want each of the %d exactly once", total, records)
	}
	for i := range records {
		if _, err := store.FindByDeviceCode(ctx, deviceCode("bob", i)); err != nil {
			t.Fatalf("the device code of another user: %v", err)
		}
		if _, err := store.FindByUserCode(ctx, fmt.Sprintf("user-bob-%d", i)); err != nil {
			t.Fatalf("the user code of another user: %v", err)
		}
	}
}
