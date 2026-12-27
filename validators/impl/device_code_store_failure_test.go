// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	validators_mock "github.com/gonewx/wicket/validators/mock"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// A device flow store failure is an error of the request, never the
// invalid_grant that makes a device give up.
func TestDeviceCodeStoreFailureIsNoInvalidGrant(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"FindByDeviceCode", "TakeByDeviceCode"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			const handle = "device-code-secret-4c1"
			failing := services_impl.NewDeviceFlowCodeService(
				&storeerrecho.DeviceFlowStore{Fail: storeerrecho.Only(method)}, services_impl.NewHandleGenerationService())
			var devices services.DeviceFlowCodeService = failing
			if method == "TakeByDeviceCode" {
				devices = foundDeviceCodes{DeviceFlowCodeService: failing, record: approvedDeviceRecord(t)}
			}
			validation := &validators_models.DeviceCodeValidationContext{DeviceCode: handle, Request: newDeviceTokenRequest(t)}

			err := createDeviceCodeValidator(devices, nil, nil, nil).Validate(context.Background(), validation)
			if !errors.Is(err, storeerrecho.ErrEcho) {
				t.Fatalf("Validate = %v, want the store failure", err)
			}
			if leaks := storeerrecho.Leaks(err.Error(), handle); len(leaks) > 0 {
				t.Fatalf("error carries %q: %v", leaks, err)
			}
		})
	}
}

// foundDeviceCodes finds record for every device code.
type foundDeviceCodes struct {
	services.DeviceFlowCodeService
	record *storage_models.DeviceCode
}

func (f foundDeviceCodes) FindByDeviceCode(context.Context, string) (*storage_models.DeviceCode, error) {
	return f.record, nil
}

type failingThrottling struct{}

func (failingThrottling) ShouldSlowDown(context.Context, string, *storage_models.DeviceCode) (bool, error) {
	return false, errors.New("throttling backend down")
}

// A throttling failure keeps the device polling and is logged as what it is.
func TestDeviceCodeThrottlingFailureIsLogged(t *testing.T) {
	t.Parallel()

	logs := &bytes.Buffer{}
	validator := NewDeviceCodeValidator(foundDeviceCodes{record: approvedDeviceRecord(t)}, validators_mock.NewTestProfileService(true),
		failingThrottling{}, fixedTestClock{now: deviceCodeTestNow}, slog.New(slog.NewTextHandler(logs, nil)))
	validation := &validators_models.DeviceCodeValidationContext{DeviceCode: "code", Request: newDeviceTokenRequest(t)}

	if err := validator.Validate(context.Background(), validation); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !errors.Is(validation.Result.Error, wicket.TokenErrorsSlowDown) {
		t.Fatalf("result error = %v, want slow_down", validation.Result.Error)
	}
	if !strings.Contains(logs.String(), "throttling backend down") || !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("log = %q, want the throttling failure at ERROR", logs)
	}
}
