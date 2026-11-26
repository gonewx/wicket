// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// takeBarrierTimeout bounds how long a find waits for the other racing
// redemptions; it only matters when a redemption never reaches the find.
const takeBarrierTimeout = 5 * time.Second

// approvedDeviceRecord returns an approved device authorization for the
// device_flow fixture client.
func approvedDeviceRecord(t *testing.T) *storage_models.DeviceCode {
	t.Helper()
	subject, err := models.NewLocalUser(models.WithLocalUserSubjectId("alice")).CreatePrincipal()
	if err != nil {
		t.Fatalf("create principal: %v", err)
	}
	record := storage_models.NewDeviceCode()
	record.ClientId = "device_flow"
	record.IsAuthorized = true
	record.Subject = subject
	record.IsOpenId = true
	record.Lifetime = 300
	record.CreationTime = deviceCodeTestNow
	record.AuthorizedScopes = []string{"openid", "profile", "resource"}
	return record
}

// newDeviceTokenRequest returns a token request authenticated as the
// device_flow fixture client.
func newDeviceTokenRequest(t *testing.T) *validators_models.ValidatedTokenRequest {
	t.Helper()
	clients, err := createClientStore()
	if err != nil {
		t.Fatalf("client store: %v", err)
	}
	client, err := clients.FindClientById(context.Background(), "device_flow")
	if err != nil {
		t.Fatalf("find client: %v", err)
	}
	request := validators_models.NewValidatedTokenRequest()
	request.SetClient(client, nil, "")
	return request
}

// missingTakeDeviceCodes finds records through the wrapped service but
// reports every take as a miss, the answer a redemption that lost the race
// receives.
type missingTakeDeviceCodes struct {
	services.DeviceFlowCodeService
}

func (m missingTakeDeviceCodes) TakeByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	return nil, storage.ErrNotFound
}

// A redemption whose take misses, because another redemption took the code
// after this one found it, is answered with invalid_grant.
func TestDeviceCodeTakeMissIsInvalidGrant(t *testing.T) {
	t.Parallel()
	codes := createDeviceCodeService()
	handle, err := codes.StoreDeviceAuthorization(context.Background(), "user-code-1", approvedDeviceRecord(t))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	validator := createDeviceCodeValidator(missingTakeDeviceCodes{DeviceFlowCodeService: codes}, nil, nil, nil)
	validation := &validators_models.DeviceCodeValidationContext{DeviceCode: handle, Request: newDeviceTokenRequest(t)}

	if err := validator.Validate(context.Background(), validation); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !errors.Is(validation.Result.Error, wicket.TokenErrorsInvalidGrant) {
		t.Fatalf("result error = %v, want invalid_grant", validation.Result.Error)
	}
}

// findBarrierDeviceCodes holds every FindByDeviceCode, after the read, until
// readers callers have read, so racing redemptions all find the code before
// any of them takes it.
type findBarrierDeviceCodes struct {
	services.DeviceFlowCodeService
	readers int
	mu      sync.Mutex
	arrived int
	release chan struct{}
}

func (b *findBarrierDeviceCodes) FindByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	record, err := b.DeviceFlowCodeService.FindByDeviceCode(ctx, deviceCode)
	b.mu.Lock()
	b.arrived++
	if b.arrived == b.readers {
		close(b.release)
	}
	b.mu.Unlock()
	select {
	case <-b.release:
	case <-time.After(takeBarrierTimeout):
	case <-ctx.Done():
	}
	return record, err
}

// Concurrent redemptions of one approved device code that have all found it:
// the take lets exactly one through, and every other one is answered with
// invalid_grant.
func TestDeviceCodeConcurrentRedemptionExactlyOnce(t *testing.T) {
	t.Parallel()
	const (
		rounds      = 20
		concurrency = 8
	)
	for round := 0; round < rounds; round++ {
		codes := createDeviceCodeService()
		handle, err := codes.StoreDeviceAuthorization(context.Background(), "user-code-1", approvedDeviceRecord(t))
		if err != nil {
			t.Fatalf("round %d store: %v", round, err)
		}
		barrier := &findBarrierDeviceCodes{DeviceFlowCodeService: codes, readers: concurrency, release: make(chan struct{})}
		validator := createDeviceCodeValidator(barrier, nil, nil, nil)

		validations := make([]*validators_models.DeviceCodeValidationContext, concurrency)
		for i := range validations {
			validations[i] = &validators_models.DeviceCodeValidationContext{DeviceCode: handle, Request: newDeviceTokenRequest(t)}
		}
		errs := make([]error, concurrency)
		var wg sync.WaitGroup
		for i := range validations {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				errs[i] = validator.Validate(context.Background(), validations[i])
			}(i)
		}
		wg.Wait()

		succeeded := 0
		for i, validation := range validations {
			if errs[i] != nil {
				t.Fatalf("round %d redemption %d: Validate = %v", round, i, errs[i])
			}
			switch {
			case validation.Result.Error == nil:
				succeeded++
			case errors.Is(validation.Result.Error, wicket.TokenErrorsInvalidGrant):
			default:
				t.Fatalf("round %d redemption %d: result error = %v, want nil or invalid_grant", round, i, validation.Result.Error)
			}
		}
		if succeeded != 1 {
			t.Fatalf("round %d: %d of %d concurrent redemptions succeeded, want exactly 1", round, succeeded, concurrency)
		}
		if _, err := codes.FindByDeviceCode(context.Background(), handle); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("round %d: device code still stored after redemption: %v", round, err)
		}
	}
}
