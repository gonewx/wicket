// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"slices"

	"github.com/gonewx/wicket/internal/signing"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/keymgmt"
	core_models "github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

// KeyMaterialService selects signing credentials and aggregates validation keys.
// When the automatic key manager is enabled it is the exclusive source of
// signing material and host signing stores do not participate in selection; host
// validation stores continue to aggregate into JWKS output. When disabled the
// service falls back entirely to host-injected stores.
type KeyMaterialService struct {
	signingStores    []storage.SigningCredentialStore
	validationStores []storage.ValidationKeysStore
	manager          *keymgmt.Manager
	logger           *slog.Logger
	// permitted decides which algorithms may sign, see
	// RestrictSigningAlgorithms; nil permits all.
	permitted func(algorithm string) bool
	// credentialUsable and validationKeyUsable decide which keys are used,
	// see RestrictKeys; nil accepts all.
	credentialUsable    func(*tokens.SigningCredentials) bool
	validationKeyUsable func(*core_models.SecurityKeyInfo) bool
	// source is what the service passes to signing.Select, see
	// ShareSelections; NewKeyMaterialService sets the service itself.
	source any
}

func NewKeyMaterialService(
	signingStores []storage.SigningCredentialStore,
	validationStores []storage.ValidationKeysStore,
	manager *keymgmt.Manager,
	logger *slog.Logger,
) *KeyMaterialService {
	s := &KeyMaterialService{
		signingStores:    signingStores,
		validationStores: validationStores,
		manager:          manager,
		logger:           logger,
	}
	s.source = s
	return s
}

// ShareSelections makes all services given the same source use one selection
// of credentials during a request to an endpoint of the server. The services
// must have the same credentials and the same restriction. By default a service
// keeps its selections to itself, and it does so with a source that is nil or
// not comparable.
//
// source should be a pointer to something of the host that is not empty, such as
// its configuration. Sources are compared with ==, so equal values that are not
// pointers count as the same source, and so may pointers to different values
// without a size, such as new(struct{}). It must be called before the service is
// used.
func (s *KeyMaterialService) ShareSelections(source any) {
	v := reflect.ValueOf(source)
	if !v.IsValid() || !v.Comparable() || v.Kind() == reflect.Pointer && v.IsNil() {
		source = s
	}
	s.source = source
}

// RestrictSigningAlgorithms makes the service hand out signing credentials of
// permitted algorithms only, whether they come from the host or from the
// automatic key manager. permitted is asked about every credential each time
// credentials are read, so its answer may change, and it must be safe for
// concurrent use. The service does not log what it leaves out. Validation keys
// are not affected. nil lifts the restriction. It must be called before the
// service is used.
func (s *KeyMaterialService) RestrictSigningAlgorithms(permitted func(algorithm string) bool) {
	s.permitted = permitted
}

// RestrictKeys makes the service leave out the signing credentials credential
// returns false for and the validation keys validationKey returns false for,
// whether they come from the host or from the automatic key manager. nil
// accepts all of that kind. A credential is asked about after its algorithm was
// permitted, see RestrictSigningAlgorithms, and a validation key before keys of
// the same key id are left out, so a refused key never hides another one.
//
// Neither function is called with nil. They are asked each time keys are read,
// so they have to be fast and safe for concurrent use, and it is up to them to
// log what they refuse. RestrictKeys must be called before the service is used;
// another call replaces both functions.
func (s *KeyMaterialService) RestrictKeys(credential func(*tokens.SigningCredentials) bool, validationKey func(*core_models.SecurityKeyInfo) bool) {
	s.credentialUsable, s.validationKeyUsable = credential, validationKey
}

func (s *KeyMaterialService) autoEnabled() bool {
	return s.manager != nil && s.manager.Enabled()
}

// signingCredentials returns the usable signing credentials of permitted
// algorithms from the active source, the default one first. Everything that signs, or
// announces what is signed with, gets its credentials here.
func (s *KeyMaterialService) signingCredentials(ctx context.Context) ([]*tokens.SigningCredentials, error) {
	credentials, err := s.sourceCredentials(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(credentials, func(c *tokens.SigningCredentials) bool {
		return s.permitted != nil && !s.permitted(c.Algorithm) || s.credentialUsable != nil && !s.credentialUsable(c)
	}), nil
}

// sourceCredentials returns the signing credentials of the active source: the
// auto manager when enabled, which returns them best first, otherwise the host
// signing stores in the order they were given.
func (s *KeyMaterialService) sourceCredentials(ctx context.Context) ([]*tokens.SigningCredentials, error) {
	var out []*tokens.SigningCredentials
	if s.autoEnabled() {
		candidates, err := s.manager.SigningCandidates(ctx)
		if err != nil {
			return nil, err
		}
		for _, c := range candidates {
			if c.Credential != nil {
				out = append(out, c.Credential)
			}
		}
		return out, nil
	}
	for _, store := range s.signingStores {
		credential, err := store.GetSigningCredentials(ctx)
		if err != nil {
			return nil, storeerr.Wrap("read signing credentials", err)
		}
		if credential != nil {
			out = append(out, credential)
		}
	}
	return out, nil
}

// GetSigningCredentials selects one signing credential of the allowed
// algorithms. During one request to an endpoint of the server it returns the
// same credential every time; another service has to share it, see
// ShareSelections.
func (s *KeyMaterialService) GetSigningCredentials(ctx context.Context, allowed []string) (*tokens.SigningCredentials, error) {
	return signing.Select(ctx, s.source, allowed, func() (*tokens.SigningCredentials, error) { return s.selectSigningCredentials(ctx, allowed) })
}

// selectSigningCredentials intersects the requested algorithms with the
// configured allowed set and returns the first credential of the source that
// remains.
func (s *KeyMaterialService) selectSigningCredentials(ctx context.Context, allowed []string) (*tokens.SigningCredentials, error) {
	credentials, err := s.signingCredentials(ctx)
	if err != nil {
		return nil, err
	}

	var configAllowed []string
	if s.autoEnabled() {
		configAllowed = s.manager.AllowedAlgorithms()
	}
	allowSet, unrestricted, emptyIntersection := resolveAllowedAlgorithms(allowed, configAllowed)
	if emptyIntersection {
		return nil, fmt.Errorf("no signing credential: requested algorithms %q do not overlap the allowed algorithm set", allowed)
	}

	for _, credential := range credentials {
		if unrestricted || allowSet[credential.Algorithm] {
			return credential, nil
		}
	}
	return nil, fmt.Errorf("no signing credential available for the requested algorithms %q", allowed)
}

// GetAllSigningCredentials returns every currently signable credential from the
// active source.
func (s *KeyMaterialService) GetAllSigningCredentials(ctx context.Context) ([]*tokens.SigningCredentials, error) {
	credentials, err := s.signingCredentials(ctx)
	if err != nil {
		return nil, err
	}
	if credentials == nil {
		credentials = []*tokens.SigningCredentials{}
	}
	return credentials, nil
}

// GetValidationKeys aggregates auto-managed validation keys and host validation
// stores, without the keys RestrictKeys leaves out. Per-host-store read errors are isolated so one failing store does not
// hide the surviving keys; a duplicate public id keeps the auto-managed key and
// omits the later duplicate. A failure of the enabled automatic key set is not
// isolated: the kids currently signing could be missing from the output, and a
// JWKS without them breaks verification, so the error propagates. Host-store
// aggregation fails closed only when every source errored and no key survived.
func (s *KeyMaterialService) GetValidationKeys(ctx context.Context) ([]*core_models.SecurityKeyInfo, error) {
	out := make([]*core_models.SecurityKeyInfo, 0)
	seen := map[string]bool{}
	var firstErr error
	failed := false

	appendKey := func(key *core_models.SecurityKeyInfo) {
		if key == nil || s.validationKeyUsable != nil && !s.validationKeyUsable(key) {
			return
		}
		if key.KeyId != "" {
			if seen[key.KeyId] {
				s.warn("omitting duplicate validation key id", "kid", key.KeyId)
				return
			}
			seen[key.KeyId] = true
		}
		out = append(out, key)
	}

	if s.autoEnabled() {
		keys, err := s.manager.ValidationKeys(ctx)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			appendKey(key)
		}
	}

	for _, store := range s.validationStores {
		keys, err := store.GetValidationKeys(ctx)
		if err != nil {
			failed = true
			if firstErr == nil {
				firstErr = storeerr.Wrap("read validation keys", err)
			}
			s.warn("validation key store read failed", storeerr.Attr(err))
			continue
		}
		for _, key := range keys {
			appendKey(key)
		}
	}

	if len(out) == 0 && failed {
		return nil, firstErr
	}
	return out, nil
}

func (s *KeyMaterialService) warn(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Warn(msg, args...)
	}
}

// resolveAllowedAlgorithms combines the caller's requested algorithms with the
// configured allowed set. An empty request defers to the configured set; an
// empty configured set (host-store mode) imposes no additional limit. A non-empty
// intersection that is empty signals an explicit error to the caller.
func resolveAllowedAlgorithms(requested, configAllowed []string) (set map[string]bool, unrestricted bool, emptyIntersection bool) {
	requestSet := toSet(requested)
	configSet := toSet(configAllowed)

	switch {
	case len(requestSet) == 0 && len(configSet) == 0:
		return nil, true, false
	case len(requestSet) == 0:
		return configSet, false, false
	case len(configSet) == 0:
		return requestSet, false, false
	default:
		intersection := map[string]bool{}
		for alg := range requestSet {
			if configSet[alg] {
				intersection[alg] = true
			}
		}
		if len(intersection) == 0 {
			return nil, false, true
		}
		return intersection, false, false
	}
}

func toSet(values []string) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	set := make(map[string]bool, len(values))
	for _, v := range values {
		if v != "" {
			set[v] = true
		}
	}
	return set
}
