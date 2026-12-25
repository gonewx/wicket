// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Echo stores for every storage port (DW-614), one method per port method,
// all of the same shape. The assertions below fail to compile when a port
// gains a method, and the redaction gate in internal/storeerr fails when a
// port has no echo store here.

package storeerrecho

import (
	"context"
	"net/url"
	"time"

	"github.com/gonewx/wicket/dynamicscheme"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/session"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

// Every port is covered.
var (
	_ storage.AuthorizationCodeStore                = (*AuthorizationCodeStore)(nil)
	_ storage.AuthorizationParametersMessageStore   = (*AuthorizationParametersMessageStore)(nil)
	_ storage.BackchannelAuthenticationRequestStore = (*BackchannelAuthenticationRequestStore)(nil)
	_ storage.ClientOriginLookup                    = (*ClientOriginLookup)(nil)
	_ storage.ClientRegistrationStore               = (*ClientRegistrationStore)(nil)
	_ storage.ClientStore                           = (*ClientStore)(nil)
	_ storage.ConsentMessageStore                   = (*ConsentMessageStore)(nil)
	_ storage.DeviceFlowStore                       = (*DeviceFlowStore)(nil)
	_ storage.MessageStore[string]                  = (*MessageStore[string])(nil)
	_ storage.PersistedGrantStore                   = (*PersistedGrantStore)(nil)
	_ storage.PushedAuthorizationRequestStore       = (*PushedAuthorizationRequestStore)(nil)
	_ storage.ReferenceTokenStore                   = (*ReferenceTokenStore)(nil)
	_ storage.RefreshTokenStore                     = (*RefreshTokenStore)(nil)
	_ storage.ResourceStore                         = (*ResourceStore)(nil)
	_ storage.SigningCredentialStore                = (*SigningCredentialStore)(nil)
	_ storage.UserConsentStore                      = (*UserConsentStore)(nil)
	_ storage.ValidationKeysStore                   = (*ValidationKeysStore)(nil)
	_ session.Store                                 = (*SessionStore)(nil)
	_ keymgmt.RecordStore                           = (*KeymgmtRecordStore)(nil)
	_ dynamicscheme.ProviderStore                   = (*DynamicschemeProviderStore)(nil)
)

// AuthorizationCodeStore is an echo storage.AuthorizationCodeStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type AuthorizationCodeStore struct {
	Inner storage.AuthorizationCodeStore
	Fail  Failing
	recorder
}

func (s *AuthorizationCodeStore) GetAuthorizationCode(a0 context.Context, a1 string) (r0 *storage_models.AuthorizationCode, err error) {
	if s.record("GetAuthorizationCode", s.Fail) {
		err = echo("AuthorizationCodeStore.GetAuthorizationCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetAuthorizationCode(a0, a1)
}

func (s *AuthorizationCodeStore) RemoveAuthorizationCode(a0 context.Context, a1 string) (err error) {
	if s.record("RemoveAuthorizationCode", s.Fail) {
		err = echo("AuthorizationCodeStore.RemoveAuthorizationCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveAuthorizationCode(a0, a1)
}

func (s *AuthorizationCodeStore) RemoveAuthorizationCodesByClient(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveAuthorizationCodesByClient", s.Fail) {
		err = echo("AuthorizationCodeStore.RemoveAuthorizationCodesByClient", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveAuthorizationCodesByClient(a0, a1)
}

func (s *AuthorizationCodeStore) RemoveAuthorizationCodesBySession(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveAuthorizationCodesBySession", s.Fail) {
		err = echo("AuthorizationCodeStore.RemoveAuthorizationCodesBySession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveAuthorizationCodesBySession(a0, a1)
}

func (s *AuthorizationCodeStore) RemoveAuthorizationCodesBySubject(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveAuthorizationCodesBySubject", s.Fail) {
		err = echo("AuthorizationCodeStore.RemoveAuthorizationCodesBySubject", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveAuthorizationCodesBySubject(a0, a1)
}

func (s *AuthorizationCodeStore) RemoveAuthorizationCodesBySubjectAndClient(a0 context.Context, a1 string, a2 string) (r0 int, err error) {
	if s.record("RemoveAuthorizationCodesBySubjectAndClient", s.Fail) {
		err = echo("AuthorizationCodeStore.RemoveAuthorizationCodesBySubjectAndClient", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveAuthorizationCodesBySubjectAndClient(a0, a1, a2)
}

func (s *AuthorizationCodeStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("AuthorizationCodeStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *AuthorizationCodeStore) StoreAuthorizationCode(a0 context.Context, a1 string, a2 *storage_models.AuthorizationCode) (err error) {
	if s.record("StoreAuthorizationCode", s.Fail) {
		err = echo("AuthorizationCodeStore.StoreAuthorizationCode", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StoreAuthorizationCode(a0, a1, a2)
}

func (s *AuthorizationCodeStore) TakeAuthorizationCode(a0 context.Context, a1 string) (r0 *storage_models.AuthorizationCode, err error) {
	if s.record("TakeAuthorizationCode", s.Fail) {
		err = echo("AuthorizationCodeStore.TakeAuthorizationCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.TakeAuthorizationCode(a0, a1)
}

// AuthorizationParametersMessageStore is an echo storage.AuthorizationParametersMessageStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type AuthorizationParametersMessageStore struct {
	Inner storage.AuthorizationParametersMessageStore
	Fail  Failing
	recorder
}

func (s *AuthorizationParametersMessageStore) Delete(a0 context.Context, a1 string) (err error) {
	if s.record("Delete", s.Fail) {
		err = echo("AuthorizationParametersMessageStore.Delete", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Delete(a0, a1)
}

func (s *AuthorizationParametersMessageStore) Read(a0 context.Context, a1 string) (r0 *messages.Message[url.Values], err error) {
	if s.record("Read", s.Fail) {
		err = echo("AuthorizationParametersMessageStore.Read", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Read(a0, a1)
}

func (s *AuthorizationParametersMessageStore) Write(a0 context.Context, a1 *messages.Message[url.Values]) (r0 string, err error) {
	if s.record("Write", s.Fail) {
		err = echo("AuthorizationParametersMessageStore.Write", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Write(a0, a1)
}

// BackchannelAuthenticationRequestStore is an echo storage.BackchannelAuthenticationRequestStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type BackchannelAuthenticationRequestStore struct {
	Inner storage.BackchannelAuthenticationRequestStore
	Fail  Failing
	recorder
}

func (s *BackchannelAuthenticationRequestStore) FindBackchannelAuthenticationRequest(a0 context.Context, a1 string) (r0 *storage_models.BackchannelAuthenticationRequest, err error) {
	if s.record("FindBackchannelAuthenticationRequest", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.FindBackchannelAuthenticationRequest", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindBackchannelAuthenticationRequest(a0, a1)
}

func (s *BackchannelAuthenticationRequestStore) RemoveBackchannelAuthenticationRequest(a0 context.Context, a1 string) (err error) {
	if s.record("RemoveBackchannelAuthenticationRequest", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequest", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveBackchannelAuthenticationRequest(a0, a1)
}

func (s *BackchannelAuthenticationRequestStore) RemoveBackchannelAuthenticationRequestsBySubject(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveBackchannelAuthenticationRequestsBySubject", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequestsBySubject", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveBackchannelAuthenticationRequestsBySubject(a0, a1)
}

func (s *BackchannelAuthenticationRequestStore) RemoveBackchannelAuthenticationRequestsBySubjectAndClient(a0 context.Context, a1 string, a2 string) (r0 int, err error) {
	if s.record("RemoveBackchannelAuthenticationRequestsBySubjectAndClient", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.RemoveBackchannelAuthenticationRequestsBySubjectAndClient", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveBackchannelAuthenticationRequestsBySubjectAndClient(a0, a1, a2)
}

func (s *BackchannelAuthenticationRequestStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *BackchannelAuthenticationRequestStore) StoreBackchannelAuthenticationRequest(a0 context.Context, a1 string, a2 *storage_models.BackchannelAuthenticationRequest) (err error) {
	if s.record("StoreBackchannelAuthenticationRequest", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.StoreBackchannelAuthenticationRequest", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StoreBackchannelAuthenticationRequest(a0, a1, a2)
}

func (s *BackchannelAuthenticationRequestStore) UpdateBackchannelAuthenticationRequest(a0 context.Context, a1 string, a2 *storage_models.BackchannelAuthenticationRequest, a3 int) (err error) {
	if s.record("UpdateBackchannelAuthenticationRequest", s.Fail) {
		err = echo("BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest", a1, a2, a3)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.UpdateBackchannelAuthenticationRequest(a0, a1, a2, a3)
}

// ClientOriginLookup is an echo storage.ClientOriginLookup: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ClientOriginLookup struct {
	Inner storage.ClientOriginLookup
	Fail  Failing
	recorder
}

func (s *ClientOriginLookup) FindClientsByAllowedOrigin(a0 context.Context, a1 string) (r0 []*storage_models.Client, err error) {
	if s.record("FindClientsByAllowedOrigin", s.Fail) {
		err = echo("ClientOriginLookup.FindClientsByAllowedOrigin", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindClientsByAllowedOrigin(a0, a1)
}

// ClientRegistrationStore is an echo storage.ClientRegistrationStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ClientRegistrationStore struct {
	Inner storage.ClientRegistrationStore
	Fail  Failing
	recorder
}

func (s *ClientRegistrationStore) FindClientById(a0 context.Context, a1 string) (r0 *storage_models.Client, err error) {
	if s.record("FindClientById", s.Fail) {
		err = echo("ClientRegistrationStore.FindClientById", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindClientById(a0, a1)
}

func (s *ClientRegistrationStore) FindClientRegistration(a0 context.Context, a1 string) (r0 *storage_models.ClientRegistration, err error) {
	if s.record("FindClientRegistration", s.Fail) {
		err = echo("ClientRegistrationStore.FindClientRegistration", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindClientRegistration(a0, a1)
}

func (s *ClientRegistrationStore) RegisterClient(a0 context.Context, a1 *storage_models.ClientRegistration) (r0 int, err error) {
	if s.record("RegisterClient", s.Fail) {
		err = echo("ClientRegistrationStore.RegisterClient", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RegisterClient(a0, a1)
}

func (s *ClientRegistrationStore) RemoveClientRegistration(a0 context.Context, a1 string, a2 int) (err error) {
	if s.record("RemoveClientRegistration", s.Fail) {
		err = echo("ClientRegistrationStore.RemoveClientRegistration", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveClientRegistration(a0, a1, a2)
}

func (s *ClientRegistrationStore) UpdateClientRegistration(a0 context.Context, a1 *storage_models.ClientRegistration, a2 int) (r0 int, err error) {
	if s.record("UpdateClientRegistration", s.Fail) {
		err = echo("ClientRegistrationStore.UpdateClientRegistration", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.UpdateClientRegistration(a0, a1, a2)
}

// ClientStore is an echo storage.ClientStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ClientStore struct {
	Inner storage.ClientStore
	Fail  Failing
	recorder
}

func (s *ClientStore) FindClientById(a0 context.Context, a1 string) (r0 *storage_models.Client, err error) {
	if s.record("FindClientById", s.Fail) {
		err = echo("ClientStore.FindClientById", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindClientById(a0, a1)
}

// ConsentMessageStore is an echo storage.ConsentMessageStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ConsentMessageStore struct {
	Inner storage.ConsentMessageStore
	Fail  Failing
	recorder
}

func (s *ConsentMessageStore) Delete(a0 context.Context, a1 string) (err error) {
	if s.record("Delete", s.Fail) {
		err = echo("ConsentMessageStore.Delete", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Delete(a0, a1)
}

func (s *ConsentMessageStore) Read(a0 context.Context, a1 string) (r0 *messages.Message[*messages.ConsentResponse], err error) {
	if s.record("Read", s.Fail) {
		err = echo("ConsentMessageStore.Read", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Read(a0, a1)
}

func (s *ConsentMessageStore) Write(a0 context.Context, a1 string, a2 *messages.Message[*messages.ConsentResponse]) (err error) {
	if s.record("Write", s.Fail) {
		err = echo("ConsentMessageStore.Write", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Write(a0, a1, a2)
}

// DeviceFlowStore is an echo storage.DeviceFlowStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type DeviceFlowStore struct {
	Inner storage.DeviceFlowStore
	Fail  Failing
	recorder
}

func (s *DeviceFlowStore) FindByDeviceCode(a0 context.Context, a1 string) (r0 *storage_models.DeviceCode, err error) {
	if s.record("FindByDeviceCode", s.Fail) {
		err = echo("DeviceFlowStore.FindByDeviceCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindByDeviceCode(a0, a1)
}

func (s *DeviceFlowStore) FindByUserCode(a0 context.Context, a1 string) (r0 *storage_models.DeviceCode, err error) {
	if s.record("FindByUserCode", s.Fail) {
		err = echo("DeviceFlowStore.FindByUserCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindByUserCode(a0, a1)
}

func (s *DeviceFlowStore) RemoveByDeviceCode(a0 context.Context, a1 string) (err error) {
	if s.record("RemoveByDeviceCode", s.Fail) {
		err = echo("DeviceFlowStore.RemoveByDeviceCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveByDeviceCode(a0, a1)
}

func (s *DeviceFlowStore) RemoveDeviceCodesBySession(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveDeviceCodesBySession", s.Fail) {
		err = echo("DeviceFlowStore.RemoveDeviceCodesBySession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveDeviceCodesBySession(a0, a1)
}

func (s *DeviceFlowStore) RemoveDeviceCodesBySubject(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveDeviceCodesBySubject", s.Fail) {
		err = echo("DeviceFlowStore.RemoveDeviceCodesBySubject", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveDeviceCodesBySubject(a0, a1)
}

func (s *DeviceFlowStore) RemoveDeviceCodesBySubjectAndClient(a0 context.Context, a1 string, a2 string) (r0 int, err error) {
	if s.record("RemoveDeviceCodesBySubjectAndClient", s.Fail) {
		err = echo("DeviceFlowStore.RemoveDeviceCodesBySubjectAndClient", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveDeviceCodesBySubjectAndClient(a0, a1, a2)
}

func (s *DeviceFlowStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("DeviceFlowStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *DeviceFlowStore) StoreDeviceAuthorization(a0 context.Context, a1 string, a2 string, a3 *storage_models.DeviceCode) (err error) {
	if s.record("StoreDeviceAuthorization", s.Fail) {
		err = echo("DeviceFlowStore.StoreDeviceAuthorization", a1, a2, a3)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StoreDeviceAuthorization(a0, a1, a2, a3)
}

func (s *DeviceFlowStore) TakeByDeviceCode(a0 context.Context, a1 string) (r0 *storage_models.DeviceCode, err error) {
	if s.record("TakeByDeviceCode", s.Fail) {
		err = echo("DeviceFlowStore.TakeByDeviceCode", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.TakeByDeviceCode(a0, a1)
}

func (s *DeviceFlowStore) UpdateByUserCode(a0 context.Context, a1 string, a2 *storage_models.DeviceCode, a3 int) (err error) {
	if s.record("UpdateByUserCode", s.Fail) {
		err = echo("DeviceFlowStore.UpdateByUserCode", a1, a2, a3)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.UpdateByUserCode(a0, a1, a2, a3)
}

// MessageStore is an echo storage.MessageStore[T]: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type MessageStore[T any] struct {
	Inner storage.MessageStore[T]
	Fail  Failing
	recorder
}

func (s *MessageStore[T]) Read(a0 context.Context, a1 string) (r0 *messages.Message[*T], err error) {
	if s.record("Read", s.Fail) {
		err = echo("MessageStore.Read", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Read(a0, a1)
}

func (s *MessageStore[T]) Write(a0 context.Context, a1 *messages.Message[*T]) (r0 string, err error) {
	if s.record("Write", s.Fail) {
		err = echo("MessageStore.Write", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Write(a0, a1)
}

// PersistedGrantStore is an echo storage.PersistedGrantStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type PersistedGrantStore struct {
	Inner storage.PersistedGrantStore
	Fail  Failing
	recorder
}

func (s *PersistedGrantStore) Get(a0 context.Context, a1 string) (r0 *storage_models.PersistedGrant, err error) {
	if s.record("Get", s.Fail) {
		err = echo("PersistedGrantStore.Get", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Get(a0, a1)
}

func (s *PersistedGrantStore) GetAll(a0 context.Context, a1 *storage.PersistedGrantFilter) (r0 []*storage_models.PersistedGrant, err error) {
	if s.record("GetAll", s.Fail) {
		err = echo("PersistedGrantStore.GetAll", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetAll(a0, a1)
}

func (s *PersistedGrantStore) Remove(a0 context.Context, a1 string) (err error) {
	if s.record("Remove", s.Fail) {
		err = echo("PersistedGrantStore.Remove", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Remove(a0, a1)
}

func (s *PersistedGrantStore) RemoveAll(a0 context.Context, a1 *storage.PersistedGrantFilter) (err error) {
	if s.record("RemoveAll", s.Fail) {
		err = echo("PersistedGrantStore.RemoveAll", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveAll(a0, a1)
}

func (s *PersistedGrantStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("PersistedGrantStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *PersistedGrantStore) Store(a0 context.Context, a1 *storage_models.PersistedGrant) (err error) {
	if s.record("Store", s.Fail) {
		err = echo("PersistedGrantStore.Store", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Store(a0, a1)
}

// PushedAuthorizationRequestStore is an echo storage.PushedAuthorizationRequestStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type PushedAuthorizationRequestStore struct {
	Inner storage.PushedAuthorizationRequestStore
	Fail  Failing
	recorder
}

func (s *PushedAuthorizationRequestStore) GetPushedAuthorizationRequest(a0 context.Context, a1 string) (r0 *storage_models.PushedAuthorizationRequest, err error) {
	if s.record("GetPushedAuthorizationRequest", s.Fail) {
		err = echo("PushedAuthorizationRequestStore.GetPushedAuthorizationRequest", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetPushedAuthorizationRequest(a0, a1)
}

func (s *PushedAuthorizationRequestStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("PushedAuthorizationRequestStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *PushedAuthorizationRequestStore) StorePushedAuthorizationRequest(a0 context.Context, a1 string, a2 *storage_models.PushedAuthorizationRequest) (err error) {
	if s.record("StorePushedAuthorizationRequest", s.Fail) {
		err = echo("PushedAuthorizationRequestStore.StorePushedAuthorizationRequest", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StorePushedAuthorizationRequest(a0, a1, a2)
}

func (s *PushedAuthorizationRequestStore) TakePushedAuthorizationRequest(a0 context.Context, a1 string) (r0 *storage_models.PushedAuthorizationRequest, err error) {
	if s.record("TakePushedAuthorizationRequest", s.Fail) {
		err = echo("PushedAuthorizationRequestStore.TakePushedAuthorizationRequest", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.TakePushedAuthorizationRequest(a0, a1)
}

// ReferenceTokenStore is an echo storage.ReferenceTokenStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ReferenceTokenStore struct {
	Inner storage.ReferenceTokenStore
	Fail  Failing
	recorder
}

func (s *ReferenceTokenStore) GetReferenceToken(a0 context.Context, a1 string) (r0 *storage_models.Token, err error) {
	if s.record("GetReferenceToken", s.Fail) {
		err = echo("ReferenceTokenStore.GetReferenceToken", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetReferenceToken(a0, a1)
}

func (s *ReferenceTokenStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("ReferenceTokenStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *ReferenceTokenStore) RemoveReferenceToken(a0 context.Context, a1 string) (err error) {
	if s.record("RemoveReferenceToken", s.Fail) {
		err = echo("ReferenceTokenStore.RemoveReferenceToken", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveReferenceToken(a0, a1)
}

func (s *ReferenceTokenStore) RemoveReferenceTokens(a0 context.Context, a1 string, a2 string) (err error) {
	if s.record("RemoveReferenceTokens", s.Fail) {
		err = echo("ReferenceTokenStore.RemoveReferenceTokens", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveReferenceTokens(a0, a1, a2)
}

func (s *ReferenceTokenStore) RemoveReferenceTokensByClient(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveReferenceTokensByClient", s.Fail) {
		err = echo("ReferenceTokenStore.RemoveReferenceTokensByClient", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveReferenceTokensByClient(a0, a1)
}

func (s *ReferenceTokenStore) RemoveReferenceTokensBySession(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveReferenceTokensBySession", s.Fail) {
		err = echo("ReferenceTokenStore.RemoveReferenceTokensBySession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveReferenceTokensBySession(a0, a1)
}

func (s *ReferenceTokenStore) RemoveReferenceTokensBySubject(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveReferenceTokensBySubject", s.Fail) {
		err = echo("ReferenceTokenStore.RemoveReferenceTokensBySubject", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveReferenceTokensBySubject(a0, a1)
}

func (s *ReferenceTokenStore) StoreReferenceToken(a0 context.Context, a1 string, a2 *storage_models.Token) (err error) {
	if s.record("StoreReferenceToken", s.Fail) {
		err = echo("ReferenceTokenStore.StoreReferenceToken", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StoreReferenceToken(a0, a1, a2)
}

// RefreshTokenStore is an echo storage.RefreshTokenStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type RefreshTokenStore struct {
	Inner storage.RefreshTokenStore
	Fail  Failing
	recorder
}

func (s *RefreshTokenStore) GetRefreshToken(a0 context.Context, a1 string) (r0 *storage_models.RefreshToken, err error) {
	if s.record("GetRefreshToken", s.Fail) {
		err = echo("RefreshTokenStore.GetRefreshToken", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetRefreshToken(a0, a1)
}

func (s *RefreshTokenStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("RefreshTokenStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *RefreshTokenStore) RemoveOnlineRefreshTokensBySession(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveOnlineRefreshTokensBySession", s.Fail) {
		err = echo("RefreshTokenStore.RemoveOnlineRefreshTokensBySession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveOnlineRefreshTokensBySession(a0, a1)
}

func (s *RefreshTokenStore) RemoveRefreshToken(a0 context.Context, a1 string) (err error) {
	if s.record("RemoveRefreshToken", s.Fail) {
		err = echo("RefreshTokenStore.RemoveRefreshToken", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveRefreshToken(a0, a1)
}

func (s *RefreshTokenStore) RemoveRefreshTokensByClient(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveRefreshTokensByClient", s.Fail) {
		err = echo("RefreshTokenStore.RemoveRefreshTokensByClient", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveRefreshTokensByClient(a0, a1)
}

func (s *RefreshTokenStore) RemoveRefreshTokensBySession(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveRefreshTokensBySession", s.Fail) {
		err = echo("RefreshTokenStore.RemoveRefreshTokensBySession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveRefreshTokensBySession(a0, a1)
}

func (s *RefreshTokenStore) RemoveRefreshTokensBySubject(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveRefreshTokensBySubject", s.Fail) {
		err = echo("RefreshTokenStore.RemoveRefreshTokensBySubject", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveRefreshTokensBySubject(a0, a1)
}

func (s *RefreshTokenStore) RemoveRefreshTokensBySubjectAndClient(a0 context.Context, a1 string, a2 string) (r0 int, err error) {
	if s.record("RemoveRefreshTokensBySubjectAndClient", s.Fail) {
		err = echo("RefreshTokenStore.RemoveRefreshTokensBySubjectAndClient", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveRefreshTokensBySubjectAndClient(a0, a1, a2)
}

func (s *RefreshTokenStore) StoreRefreshToken(a0 context.Context, a1 string, a2 *storage_models.RefreshToken) (err error) {
	if s.record("StoreRefreshToken", s.Fail) {
		err = echo("RefreshTokenStore.StoreRefreshToken", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StoreRefreshToken(a0, a1, a2)
}

func (s *RefreshTokenStore) UpdateRefreshToken(a0 context.Context, a1 string, a2 *storage_models.RefreshToken, a3 int) (err error) {
	if s.record("UpdateRefreshToken", s.Fail) {
		err = echo("RefreshTokenStore.UpdateRefreshToken", a1, a2, a3)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.UpdateRefreshToken(a0, a1, a2, a3)
}

// ResourceStore is an echo storage.ResourceStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ResourceStore struct {
	Inner storage.ResourceStore
	Fail  Failing
	recorder
}

func (s *ResourceStore) FindApiResourcesByName(a0 context.Context, a1 []string) (r0 []*storage_models.ApiResource, err error) {
	if s.record("FindApiResourcesByName", s.Fail) {
		err = echo("ResourceStore.FindApiResourcesByName", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindApiResourcesByName(a0, a1)
}

func (s *ResourceStore) FindApiScopesByName(a0 context.Context, a1 []string) (r0 []*storage_models.ApiScope, err error) {
	if s.record("FindApiScopesByName", s.Fail) {
		err = echo("ResourceStore.FindApiScopesByName", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindApiScopesByName(a0, a1)
}

func (s *ResourceStore) FindIdentityResourcesByScope(a0 context.Context, a1 []string) (r0 []*storage_models.IdentityResource, err error) {
	if s.record("FindIdentityResourcesByScope", s.Fail) {
		err = echo("ResourceStore.FindIdentityResourcesByScope", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindIdentityResourcesByScope(a0, a1)
}

func (s *ResourceStore) FindResourcesByScope(a0 context.Context, a1 []string) (r0 *storage_models.Resources, err error) {
	if s.record("FindResourcesByScope", s.Fail) {
		err = echo("ResourceStore.FindResourcesByScope", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.FindResourcesByScope(a0, a1)
}

func (s *ResourceStore) GetAllEnabledResources(a0 context.Context) (r0 *storage_models.Resources, err error) {
	if s.record("GetAllEnabledResources", s.Fail) {
		err = echo("ResourceStore.GetAllEnabledResources")
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetAllEnabledResources(a0)
}

// SigningCredentialStore is an echo storage.SigningCredentialStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type SigningCredentialStore struct {
	Inner storage.SigningCredentialStore
	Fail  Failing
	recorder
}

func (s *SigningCredentialStore) GetSigningCredentials(a0 context.Context) (r0 *tokens.SigningCredentials, err error) {
	if s.record("GetSigningCredentials", s.Fail) {
		err = echo("SigningCredentialStore.GetSigningCredentials")
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetSigningCredentials(a0)
}

// UserConsentStore is an echo storage.UserConsentStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type UserConsentStore struct {
	Inner storage.UserConsentStore
	Fail  Failing
	recorder
}

func (s *UserConsentStore) GetAllUserConsents(a0 context.Context, a1 string) (r0 []*storage_models.Consent, err error) {
	if s.record("GetAllUserConsents", s.Fail) {
		err = echo("UserConsentStore.GetAllUserConsents", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetAllUserConsents(a0, a1)
}

func (s *UserConsentStore) GetUserConsent(a0 context.Context, a1 string, a2 string) (r0 *storage_models.Consent, err error) {
	if s.record("GetUserConsent", s.Fail) {
		err = echo("UserConsentStore.GetUserConsent", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetUserConsent(a0, a1, a2)
}

func (s *UserConsentStore) RemoveExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("RemoveExpired", s.Fail) {
		err = echo("UserConsentStore.RemoveExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveExpired(a0, a1)
}

func (s *UserConsentStore) RemoveUserConsent(a0 context.Context, a1 string, a2 string) (err error) {
	if s.record("RemoveUserConsent", s.Fail) {
		err = echo("UserConsentStore.RemoveUserConsent", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveUserConsent(a0, a1, a2)
}

func (s *UserConsentStore) RemoveUserConsentsByClient(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveUserConsentsByClient", s.Fail) {
		err = echo("UserConsentStore.RemoveUserConsentsByClient", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveUserConsentsByClient(a0, a1)
}

func (s *UserConsentStore) RemoveUserConsentsBySubject(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("RemoveUserConsentsBySubject", s.Fail) {
		err = echo("UserConsentStore.RemoveUserConsentsBySubject", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RemoveUserConsentsBySubject(a0, a1)
}

func (s *UserConsentStore) StoreUserConsent(a0 context.Context, a1 *storage_models.Consent) (err error) {
	if s.record("StoreUserConsent", s.Fail) {
		err = echo("UserConsentStore.StoreUserConsent", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.StoreUserConsent(a0, a1)
}

// ValidationKeysStore is an echo storage.ValidationKeysStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type ValidationKeysStore struct {
	Inner storage.ValidationKeysStore
	Fail  Failing
	recorder
}

func (s *ValidationKeysStore) GetValidationKeys(a0 context.Context) (r0 []*models.SecurityKeyInfo, err error) {
	if s.record("GetValidationKeys", s.Fail) {
		err = echo("ValidationKeysStore.GetValidationKeys")
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetValidationKeys(a0)
}

// SessionStore is an echo session.Store: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type SessionStore struct {
	Inner session.Store
	Fail  Failing
	recorder
}

func (s *SessionStore) AddClientID(a0 context.Context, a1 string, a2 string) (err error) {
	if s.record("AddClientID", s.Fail) {
		err = echo("SessionStore.AddClientID", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.AddClientID(a0, a1, a2)
}

func (s *SessionStore) CreateSession(a0 context.Context, a1 *session.Record) (err error) {
	if s.record("CreateSession", s.Fail) {
		err = echo("SessionStore.CreateSession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.CreateSession(a0, a1)
}

func (s *SessionStore) DeleteExpired(a0 context.Context, a1 time.Time) (r0 int, err error) {
	if s.record("DeleteExpired", s.Fail) {
		err = echo("SessionStore.DeleteExpired", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.DeleteExpired(a0, a1)
}

func (s *SessionStore) DeleteSession(a0 context.Context, a1 string) (err error) {
	if s.record("DeleteSession", s.Fail) {
		err = echo("SessionStore.DeleteSession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.DeleteSession(a0, a1)
}

func (s *SessionStore) DeleteSessionsBySubjectID(a0 context.Context, a1 string) (r0 int, err error) {
	if s.record("DeleteSessionsBySubjectID", s.Fail) {
		err = echo("SessionStore.DeleteSessionsBySubjectID", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.DeleteSessionsBySubjectID(a0, a1)
}

func (s *SessionStore) GetSession(a0 context.Context, a1 string) (r0 *session.Record, err error) {
	if s.record("GetSession", s.Fail) {
		err = echo("SessionStore.GetSession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetSession(a0, a1)
}

func (s *SessionStore) GetSessionsBySubjectID(a0 context.Context, a1 string) (r0 []*session.Record, err error) {
	if s.record("GetSessionsBySubjectID", s.Fail) {
		err = echo("SessionStore.GetSessionsBySubjectID", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetSessionsBySubjectID(a0, a1)
}

func (s *SessionStore) RenewSession(a0 context.Context, a1 string, a2 time.Time, a3 time.Time) (r0 *session.Record, err error) {
	if s.record("RenewSession", s.Fail) {
		err = echo("SessionStore.RenewSession", a1, a2, a3)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.RenewSession(a0, a1, a2, a3)
}

func (s *SessionStore) TouchSession(a0 context.Context, a1 string, a2 time.Time) (err error) {
	if s.record("TouchSession", s.Fail) {
		err = echo("SessionStore.TouchSession", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.TouchSession(a0, a1, a2)
}

func (s *SessionStore) UpdateSession(a0 context.Context, a1 *session.Record) (err error) {
	if s.record("UpdateSession", s.Fail) {
		err = echo("SessionStore.UpdateSession", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.UpdateSession(a0, a1)
}

// KeymgmtRecordStore is an echo keymgmt.RecordStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type KeymgmtRecordStore struct {
	Inner keymgmt.RecordStore
	Fail  Failing
	recorder
}

func (s *KeymgmtRecordStore) Create(a0 context.Context, a1 *keymgmt.Record) (err error) {
	if s.record("Create", s.Fail) {
		err = echo("KeymgmtRecordStore.Create", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Create(a0, a1)
}

func (s *KeymgmtRecordStore) Delete(a0 context.Context, a1 string) (err error) {
	if s.record("Delete", s.Fail) {
		err = echo("KeymgmtRecordStore.Delete", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Delete(a0, a1)
}

func (s *KeymgmtRecordStore) Get(a0 context.Context, a1 string) (r0 *keymgmt.Record, err error) {
	if s.record("Get", s.Fail) {
		err = echo("KeymgmtRecordStore.Get", a1)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Get(a0, a1)
}

func (s *KeymgmtRecordStore) List(a0 context.Context) (r0 []*keymgmt.Record, err error) {
	if s.record("List", s.Fail) {
		err = echo("KeymgmtRecordStore.List")
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.List(a0)
}

func (s *KeymgmtRecordStore) Update(a0 context.Context, a1 *keymgmt.Record, a2 uint64) (err error) {
	if s.record("Update", s.Fail) {
		err = echo("KeymgmtRecordStore.Update", a1, a2)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.Update(a0, a1, a2)
}

// DynamicschemeProviderStore is an echo dynamicscheme.ProviderStore: a method listed by Fail returns an
// *Error echoing its arguments; every other method goes to Inner, or
// returns zero values when Inner is nil.
type DynamicschemeProviderStore struct {
	Inner dynamicscheme.ProviderStore
	Fail  Failing
	recorder
}

func (s *DynamicschemeProviderStore) AllProviders() (r0 []*dynamicscheme.Provider, err error) {
	if s.record("AllProviders", s.Fail) {
		err = echo("DynamicschemeProviderStore.AllProviders")
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.AllProviders()
}

func (s *DynamicschemeProviderStore) DeleteProvider(a0 string) (err error) {
	if s.record("DeleteProvider", s.Fail) {
		err = echo("DynamicschemeProviderStore.DeleteProvider", a0)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.DeleteProvider(a0)
}

func (s *DynamicschemeProviderStore) GetProvider(a0 string) (r0 *dynamicscheme.Provider, err error) {
	if s.record("GetProvider", s.Fail) {
		err = echo("DynamicschemeProviderStore.GetProvider", a0)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.GetProvider(a0)
}

func (s *DynamicschemeProviderStore) PutProvider(a0 *dynamicscheme.Provider) (err error) {
	if s.record("PutProvider", s.Fail) {
		err = echo("DynamicschemeProviderStore.PutProvider", a0)
		return
	}
	if s.Inner == nil {
		return
	}
	return s.Inner.PutProvider(a0)
}
