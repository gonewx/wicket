// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

var errPollRereadUnavailable = errors.New("request store unavailable on reread")

// pollRaceStore wraps a memory CIBA request store. Before the first update
// it lets another writer act on the inner store (beforeUpdate), and before
// the second find (the reread after a conflict) it can fail the read or act
// on the inner store (beforeReread). It counts finds and updates and keeps a
// value snapshot of the first record it handed out.
type pollRaceStore struct {
	*memory.MemoryBackchannelAuthenticationRequestStore
	beforeUpdate func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore)
	beforeReread func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) error
	t            *testing.T

	finds         int
	updates       int
	updateVersion int
	firstFound    *storage_models.BackchannelAuthenticationRequest
	firstSnapshot storage_models.BackchannelAuthenticationRequest
}

func (s *pollRaceStore) FindBackchannelAuthenticationRequest(ctx context.Context, requestID string) (*storage_models.BackchannelAuthenticationRequest, error) {
	s.finds++
	if s.finds == 2 && s.beforeReread != nil {
		if err := s.beforeReread(s.t, s.MemoryBackchannelAuthenticationRequestStore); err != nil {
			return nil, err
		}
	}
	found, err := s.MemoryBackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest(ctx, requestID)
	if s.finds == 1 && err == nil {
		s.firstFound = found
		s.firstSnapshot = *found
	}
	return found, err
}

func (s *pollRaceStore) UpdateBackchannelAuthenticationRequest(ctx context.Context, requestID string, data *storage_models.BackchannelAuthenticationRequest, expectedVersion int) error {
	s.updates++
	s.updateVersion = expectedVersion
	if s.updates == 1 && s.beforeUpdate != nil {
		s.beforeUpdate(s.t, s.MemoryBackchannelAuthenticationRequestStore)
	}
	return s.MemoryBackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)
}

// writeAsOther writes change onto a copy of the stored request with the
// version it read, as another writer racing the poll would.
func writeAsOther(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore, change func(*storage_models.BackchannelAuthenticationRequest)) {
	t.Helper()
	read, err := inner.FindBackchannelAuthenticationRequest(context.Background(), "req")
	if err != nil {
		t.Fatalf("other writer find: %v", err)
	}
	other := *read
	change(&other)
	if err := inner.UpdateBackchannelAuthenticationRequest(context.Background(), "req", &other, read.Version); err != nil {
		t.Fatalf("other writer update: %v", err)
	}
}

// TestBackchannelPollWriteBackVersionGuard covers the write-back of a poll of
// a pending request: it is guarded by the version the poll read, and when
// another writer got there first the poll reads the request once more and
// answers from that state without writing again.
func TestBackchannelPollWriteBackVersionGuard(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 8, 8, 0, 0, 0, time.UTC)
	subject := claims.NewClaimsPrincipal()
	for name, tt := range map[string]struct {
		beforeUpdate func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore)
		beforeReread func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) error
		wantErr      error // error returned by Validate
		wantResult   error // validation.Result.Error; nil means success
		wantFinds    int
		wantStatus   storage_models.BackchannelAuthenticationRequestStatus
		wantMissing  bool
		wantVersion  int
		wantInterval int
		wantLastPoll bool
	}{
		"host approves before the write-back": {
			beforeUpdate: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) {
				writeAsOther(t, inner, func(r *storage_models.BackchannelAuthenticationRequest) {
					r.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
					r.Subject = subject
				})
			},
			wantFinds:   2,
			wantStatus:  storage_models.BackchannelAuthenticationRequestStatusApproved,
			wantVersion: 2,
		},
		"host denies before the write-back": {
			beforeUpdate: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) {
				writeAsOther(t, inner, func(r *storage_models.BackchannelAuthenticationRequest) {
					r.Status = storage_models.BackchannelAuthenticationRequestStatusDenied
				})
			},
			wantResult:  wicket.TokenErrorsAccessDenied,
			wantFinds:   2,
			wantStatus:  storage_models.BackchannelAuthenticationRequestStatusDenied,
			wantVersion: 2,
		},
		"another poll writes back first": {
			beforeUpdate: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) {
				writeAsOther(t, inner, func(r *storage_models.BackchannelAuthenticationRequest) {
					polled := now
					r.LastPollTime = &polled
				})
			},
			wantResult:   wicket.TokenErrorsSlowDown,
			wantFinds:    2,
			wantStatus:   storage_models.BackchannelAuthenticationRequestStatusPending,
			wantVersion:  2,
			wantInterval: 5,
			wantLastPoll: true,
		},
		"reread after the conflict fails": {
			beforeUpdate: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) {
				writeAsOther(t, inner, func(r *storage_models.BackchannelAuthenticationRequest) {
					r.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
				})
			},
			beforeReread: func(*testing.T, *memory.MemoryBackchannelAuthenticationRequestStore) error {
				return errPollRereadUnavailable
			},
			wantErr:     errPollRereadUnavailable,
			wantFinds:   2,
			wantStatus:  storage_models.BackchannelAuthenticationRequestStatusApproved,
			wantVersion: 2,
		},
		"request removed after the conflict": {
			beforeUpdate: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) {
				writeAsOther(t, inner, func(r *storage_models.BackchannelAuthenticationRequest) {
					r.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
				})
			},
			beforeReread: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) error {
				if err := inner.RemoveBackchannelAuthenticationRequest(context.Background(), "req"); err != nil {
					t.Fatalf("remove: %v", err)
				}
				return nil
			},
			wantResult:  wicket.TokenErrorsInvalidGrant,
			wantFinds:   2,
			wantMissing: true,
		},
		// The grants of the user are revoked between the read and the
		// write-back: the poll does not bring the request back.
		"request removed before the write-back": {
			beforeUpdate: func(t *testing.T, inner *memory.MemoryBackchannelAuthenticationRequestStore) {
				if err := inner.RemoveBackchannelAuthenticationRequest(context.Background(), "req"); err != nil {
					t.Fatalf("remove: %v", err)
				}
			},
			wantResult:  wicket.TokenErrorsInvalidGrant,
			wantFinds:   2,
			wantMissing: true,
		},
		"uncontested poll writes back with the version read": {
			wantResult:   wicket.TokenErrorsAuthorizationPending,
			wantFinds:    1,
			wantStatus:   storage_models.BackchannelAuthenticationRequestStatusPending,
			wantVersion:  2,
			wantInterval: 5,
			wantLastPoll: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			options := config_options.NewWicketOptions()
			clock := &cibaTestClock{now: now}
			store := &pollRaceStore{
				MemoryBackchannelAuthenticationRequestStore: memory.NewMemoryBackchannelAuthenticationRequestStore(),
				beforeUpdate: tt.beforeUpdate,
				beforeReread: tt.beforeReread,
				t:            t,
			}
			pending := &storage_models.BackchannelAuthenticationRequest{
				RequestId:      "req",
				ClientId:       "client",
				Status:         storage_models.BackchannelAuthenticationRequestStatusPending,
				ExpirationTime: now.Add(time.Minute),
				PollInterval:   5,
			}
			if err := store.MemoryBackchannelAuthenticationRequestStore.StoreBackchannelAuthenticationRequest(context.Background(), "req", pending); err != nil {
				t.Fatalf("store request: %v", err)
			}
			validator := NewBackchannelAuthenticationRequestIdValidator(
				store,
				services_impl.NewBackchannelAuthenticationThrottlingService(options, clock),
				clock,
			)
			request := validators_models.NewValidatedTokenRequest()
			request.SetClient(newCIBAClient(t), nil, "")
			validation := &validators_models.BackchannelAuthenticationRequestIdValidationContext{
				RequestId: "req",
				Request:   request,
			}

			err := validator.Validate(context.Background(), validation)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Validate error = %v, want %v", err, tt.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("Validate error = %v, want nil", err)
				}
				if validation.Result == nil {
					t.Fatal("Validate set no result")
				}
				if !errors.Is(validation.Result.Error, tt.wantResult) || (tt.wantResult == nil && validation.Result.Error != nil) {
					t.Fatalf("result error = %v, want %v", validation.Result.Error, tt.wantResult)
				}
				if tt.wantResult == nil {
					got := validation.Request.BackchannelAuthenticationRequest
					if got == nil || got.Status != storage_models.BackchannelAuthenticationRequestStatusApproved {
						t.Fatalf("validated request = %+v, want the approved record", got)
					}
					if validation.Request.Subject != subject {
						t.Fatalf("validated subject = %v, want the approving subject", validation.Request.Subject)
					}
				}
			}

			if store.updates != 1 {
				t.Fatalf("update calls = %d, want exactly 1", store.updates)
			}
			if store.updateVersion != 1 {
				t.Fatalf("write-back expected version = %d, want the version read (1)", store.updateVersion)
			}
			if store.finds != tt.wantFinds {
				t.Fatalf("find calls = %d, want %d", store.finds, tt.wantFinds)
			}
			if store.firstFound == nil || store.firstFound.LastPollTime != nil || store.firstFound.Version != 1 ||
				store.firstFound.PollInterval != store.firstSnapshot.PollInterval || store.firstFound.Status != store.firstSnapshot.Status {
				t.Fatalf("record handed out by the first find was modified: %+v, snapshot %+v", store.firstFound, store.firstSnapshot)
			}

			stored, err := store.MemoryBackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest(context.Background(), "req")
			if tt.wantMissing {
				if !errors.Is(err, storage.ErrNotFound) {
					t.Fatalf("stored request = %+v, %v; want ErrNotFound", stored, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("find stored request: %v", err)
			}
			if stored.Status != tt.wantStatus || stored.Version != tt.wantVersion {
				t.Fatalf("stored status %q version %d, want %q version %d", stored.Status, stored.Version, tt.wantStatus, tt.wantVersion)
			}
			if tt.wantInterval > 0 && stored.PollInterval != tt.wantInterval {
				t.Fatalf("stored poll interval = %d, want %d", stored.PollInterval, tt.wantInterval)
			}
			if tt.wantLastPoll && (stored.LastPollTime == nil || !stored.LastPollTime.Equal(now)) {
				t.Fatalf("stored last poll time = %v, want %v", stored.LastPollTime, now)
			}
		})
	}
}
