// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"fmt"

	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
)

type UserCodeService struct {
	generators []services.UserCodeGenerator
}

func NewUserCodeService(generators []services.UserCodeGenerator) *UserCodeService {
	return &UserCodeService{generators: generators}
}

func (s *UserCodeService) GetGenerator(codeType string) services.UserCodeGenerator {
	for _, generator := range s.generators {
		if generator.GetUserCodeType() == codeType {
			return generator
		}
	}
	return NewNumericUserCodeGenerator()
}

type DeviceFlowCodeService struct {
	store   storage.DeviceFlowStore
	handles services.HandleGenerationService
}

func NewDeviceFlowCodeService(store storage.DeviceFlowStore, handles services.HandleGenerationService) *DeviceFlowCodeService {
	return &DeviceFlowCodeService{store: store, handles: handles}
}

// The DeviceFlowCodeService methods redact the device flow store's errors
// (DW-613, DW-614): the store's error text may repeat the user code, device
// code or session id it was given, so a failure reads "<op>: <type of the
// store's error>" (storeerr.Wrap) and unwraps to the store's error, so that
// errors.Is still finds storage.ErrNotFound and storage.ErrVersionConflict.

func (s *DeviceFlowCodeService) StoreDeviceAuthorization(ctx context.Context, userCode string, data *storage_models.DeviceCode) (string, error) {
	deviceCode, err := s.handles.Generate()
	if err != nil {
		return "", fmt.Errorf("store device authorization: generate device code: %w", err)
	}
	if err := s.store.StoreDeviceAuthorization(ctx, deviceCode, userCode, data); err != nil {
		return deviceCode, storeerr.Wrap("store device authorization", err)
	}
	return deviceCode, nil
}
func (s *DeviceFlowCodeService) FindByUserCode(ctx context.Context, userCode string) (*storage_models.DeviceCode, error) {
	record, err := s.store.FindByUserCode(ctx, userCode)
	return record, storeerr.Wrap("find device authorization by user code", err)
}
func (s *DeviceFlowCodeService) FindByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	record, err := s.store.FindByDeviceCode(ctx, deviceCode)
	return record, storeerr.Wrap("find device authorization by device code", err)
}
func (s *DeviceFlowCodeService) UpdateByUserCode(ctx context.Context, userCode string, data *storage_models.DeviceCode, expectedVersion int) error {
	return storeerr.Wrap("update device authorization by user code", s.store.UpdateByUserCode(ctx, userCode, data, expectedVersion))
}
func (s *DeviceFlowCodeService) TakeByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	record, err := s.store.TakeByDeviceCode(ctx, deviceCode)
	return record, storeerr.Wrap("take device authorization by device code", err)
}
func (s *DeviceFlowCodeService) RemoveByDeviceCode(ctx context.Context, deviceCode string) error {
	return storeerr.Wrap("remove device authorization by device code", s.store.RemoveByDeviceCode(ctx, deviceCode))
}
