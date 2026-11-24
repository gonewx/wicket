// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// stubHandles answers every handle request with a fixed handle or error.
type stubHandles struct {
	handle string
	err    error
	calls  int
}

func (s *stubHandles) Generate() (string, error) {
	s.calls++
	return s.handle, s.err
}

// A token service built by its constructor draws reference token handles from
// the default generator.
func TestTokenServiceDefaultHandleGenerator(t *testing.T) {
	store := &retainingReferenceStore{}
	svc := newReferenceTokenService(store, &capturingTokenCreation{}, nil)

	handle, err := svc.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))

	require.NoError(t, err)
	require.Regexp(t, referenceHandlePattern, handle)
	require.Equal(t, []string{handle}, store.handles)
}

// An installed generator supplies the handle the token is stored under and
// answered with.
func TestTokenServiceInstalledHandleGenerator(t *testing.T) {
	store := &retainingReferenceStore{}
	creation := &capturingTokenCreation{}
	svc := newReferenceTokenService(store, creation, nil)
	handles := &stubHandles{handle: "stub-handle"}
	svc.SetHandleGenerationService(handles)

	handle, err := svc.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))

	require.NoError(t, err)
	require.Equal(t, "stub-handle", handle)
	require.Equal(t, []string{"stub-handle"}, store.handles)
	require.Len(t, store.tokens, 1)
	require.Equal(t, 1, handles.calls)
	require.Nil(t, creation.captured)
}

// A failing generator fails the issuance before anything is stored.
func TestTokenServiceInstalledHandleGeneratorFails(t *testing.T) {
	store := &retainingReferenceStore{}
	creation := &capturingTokenCreation{}
	svc := newReferenceTokenService(store, creation, nil)
	cause := errors.New("no entropy")
	svc.SetHandleGenerationService(&stubHandles{err: cause})

	handle, err := svc.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))

	require.EqualError(t, err, "create security token: generate reference token handle: no entropy")
	require.ErrorIs(t, err, cause)
	require.Empty(t, handle)
	require.Empty(t, store.handles)
	require.Nil(t, creation.captured)
}

// A generator answering an empty handle fails the issuance before anything
// is stored.
func TestTokenServiceInstalledHandleGeneratorAnswersEmpty(t *testing.T) {
	store := &retainingReferenceStore{}
	creation := &capturingTokenCreation{}
	svc := newReferenceTokenService(store, creation, nil)
	svc.SetHandleGenerationService(&stubHandles{})

	handle, err := svc.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))

	require.EqualError(t, err, "create security token: generate reference token handle: empty handle")
	require.Empty(t, handle)
	require.Empty(t, store.handles)
	require.Nil(t, creation.captured)
}

// Installing nil restores the default generator.
func TestTokenServiceNilHandleGeneratorRestoresDefault(t *testing.T) {
	store := &retainingReferenceStore{}
	svc := newReferenceTokenService(store, &capturingTokenCreation{}, nil)
	svc.SetHandleGenerationService(&stubHandles{handle: "stub-handle"})
	svc.SetHandleGenerationService(nil)

	handle, err := svc.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))

	require.NoError(t, err)
	require.Regexp(t, referenceHandlePattern, handle)
	require.Equal(t, []string{handle}, store.handles)
}

// A token service built as a literal still draws handles from the default
// generator.
func TestTokenServiceLiteralUsesDefaultHandleGenerator(t *testing.T) {
	store := &retainingReferenceStore{}
	svc := &TokenService{reference: store, clock: fixedClock{}}

	handle, err := svc.CreateSecurityToken(context.Background(), referenceAccessToken("client-r"))

	require.NoError(t, err)
	require.Regexp(t, referenceHandlePattern, handle)
	require.Equal(t, []string{handle}, store.handles)
}
