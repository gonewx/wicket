// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"fmt"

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
	if len(s.generators) > 0 {
		return s.generators[0]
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

func (s *DeviceFlowCodeService) StoreDeviceAuthorization(ctx context.Context, userCode string, data *storage_models.DeviceCode) (string, error) {
	deviceCode, err := s.handles.Generate()
	if err != nil {
		return "", fmt.Errorf("store device authorization: generate device code: %w", err)
	}
	return deviceCode, s.store.StoreDeviceAuthorization(ctx, deviceCode, userCode, data)
}
func (s *DeviceFlowCodeService) FindByUserCode(ctx context.Context, userCode string) (*storage_models.DeviceCode, error) {
	return s.store.FindByUserCode(ctx, userCode)
}
func (s *DeviceFlowCodeService) FindByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	return s.store.FindByDeviceCode(ctx, deviceCode)
}
func (s *DeviceFlowCodeService) UpdateByUserCode(ctx context.Context, userCode string, data *storage_models.DeviceCode, expectedVersion int) error {
	return s.store.UpdateByUserCode(ctx, userCode, data, expectedVersion)
}
func (s *DeviceFlowCodeService) TakeByDeviceCode(ctx context.Context, deviceCode string) (*storage_models.DeviceCode, error) {
	return s.store.TakeByDeviceCode(ctx, deviceCode)
}
func (s *DeviceFlowCodeService) RemoveByDeviceCode(ctx context.Context, deviceCode string) error {
	return s.store.RemoveByDeviceCode(ctx, deviceCode)
}
