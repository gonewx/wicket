// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gonewx/wicket/dp"
	"github.com/gonewx/wicket/keymgmt"
	core_models "github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/tokens"
)

type fakeSigningStore struct {
	credential *tokens.SigningCredentials
	err        error
}

func (s fakeSigningStore) GetSigningCredentials(ctx context.Context) (*tokens.SigningCredentials, error) {
	return s.credential, s.err
}

type fakeValidationStore struct {
	keys []*core_models.SecurityKeyInfo
	err  error
}

func (s fakeValidationStore) GetValidationKeys(ctx context.Context) ([]*core_models.SecurityKeyInfo, error) {
	return s.keys, s.err
}

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Date(2026, 7, 8, 0, 0, 0, 0, time.UTC) }

type reversibleProvider struct{}

func (reversibleProvider) Create(string) dp.DataProtector { return reversibleProtector{} }

type reversibleProtector struct{}

func (p reversibleProtector) Create(string) dp.DataProtector { return p }

func (reversibleProtector) Protect(data []byte) []byte { return append([]byte("p:"), data...) }
func (reversibleProtector) Unprotect(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return nil, errors.New("corrupt")
	}
	return data[2:], nil
}

func hostCredential(t *testing.T, algorithm, kid string) *tokens.SigningCredentials {
	t.Helper()
	credential, err := tokens.NewSigningCredentials("host-key", tokens.WithAlgorithm(algorithm), tokens.WithKid(kid))
	if err != nil {
		t.Fatalf("build host credential: %v", err)
	}
	return credential
}

func enabledManager(store keymgmt.RecordStore) *keymgmt.Manager {
	return keymgmt.NewManager(keymgmt.Config{
		Enabled:            true,
		AutoCreate:         true,
		RotationInterval:   time.Hour,
		ActivationLeadTime: 10 * time.Minute,
		RetentionDuration:  20 * time.Minute,
		AllowedAlgorithms:  []string{keymgmt.AlgES256},
		DefaultAlgorithm:   keymgmt.AlgES256,
		CacheTTL:           time.Minute,
		ClockSkew:          time.Minute,
	}, store, reversibleProvider{}, fixedClock{}, rand.Reader, nil)
}

func TestResolveAllowedAlgorithms(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		requested     []string
		configAllowed []string
		wantEmpty     bool
		wantUnrest    bool
		wantMember    string
		wantNonMember string
	}{
		"no limits is unrestricted": {
			wantUnrest: true,
		},
		"config only": {
			configAllowed: []string{"ES256"},
			wantMember:    "ES256",
			wantNonMember: "RS256",
		},
		"request only": {
			requested:     []string{"RS256"},
			wantMember:    "RS256",
			wantNonMember: "ES256",
		},
		"intersection": {
			requested:     []string{"RS256", "ES256"},
			configAllowed: []string{"ES256", "ES384"},
			wantMember:    "ES256",
			wantNonMember: "RS256",
		},
		"empty intersection": {
			requested:     []string{"RS256"},
			configAllowed: []string{"ES256"},
			wantEmpty:     true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			set, unrestricted, empty := resolveAllowedAlgorithms(tc.requested, tc.configAllowed)
			if empty != tc.wantEmpty {
				t.Fatalf("emptyIntersection = %v, want %v", empty, tc.wantEmpty)
			}
			if unrestricted != tc.wantUnrest {
				t.Fatalf("unrestricted = %v, want %v", unrestricted, tc.wantUnrest)
			}
			if tc.wantMember != "" && !unrestricted && !set[tc.wantMember] {
				t.Fatalf("expected %q to be allowed", tc.wantMember)
			}
			if tc.wantNonMember != "" && !unrestricted && set[tc.wantNonMember] {
				t.Fatalf("expected %q to be disallowed", tc.wantNonMember)
			}
		})
	}
}

func TestKeyMaterialServiceHostSelection(t *testing.T) {
	t.Parallel()

	svc := NewKeyMaterialService(
		[]storage.SigningCredentialStore{
			fakeSigningStore{credential: hostCredential(t, "ES256", "kid-b")},
			fakeSigningStore{credential: hostCredential(t, "RS256", "kid-a")},
		},
		nil, nil, nil,
	)

	// Empty request: the credential of the first store, whatever its key id.
	credential, err := svc.GetSigningCredentials(context.Background(), nil)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if credential.Kid != "kid-b" {
		t.Fatalf("selected kid = %q, want kid-b of the first store", credential.Kid)
	}

	// Restrict to ES256: only the ES256 host credential qualifies.
	credential, err = svc.GetSigningCredentials(context.Background(), []string{"ES256"})
	if err != nil {
		t.Fatalf("select ES256: %v", err)
	}
	if credential.Algorithm != "ES256" || credential.Kid != "kid-b" {
		t.Fatalf("selected %q/%q, want ES256/kid-b", credential.Algorithm, credential.Kid)
	}

	// Request an algorithm no host store offers: explicit error.
	if _, err := svc.GetSigningCredentials(context.Background(), []string{"ES512"}); err == nil {
		t.Fatal("expected error for unavailable algorithm")
	}
}

func TestTheFirstStoreHoldsTheDefaultCredential(t *testing.T) {
	t.Parallel()

	former := fakeSigningStore{credential: hostCredential(t, "RS256", "m")}
	smaller := fakeSigningStore{credential: hostCredential(t, "ES256", "a")}
	empty := fakeSigningStore{}
	for name, tc := range map[string]struct {
		stores  []storage.SigningCredentialStore
		allowed []string
		want    string
	}{
		"added at the end":          {[]storage.SigningCredentialStore{former, smaller}, nil, "m"},
		"moved to the front":        {[]storage.SigningCredentialStore{smaller, former}, nil, "a"},
		"the first store is empty":  {[]storage.SigningCredentialStore{empty, former, smaller}, nil, "m"},
		"both algorithms allowed":   {[]storage.SigningCredentialStore{former, smaller}, []string{"ES256", "RS256"}, "m"},
		"only the second one fits":  {[]storage.SigningCredentialStore{former, smaller}, []string{"ES256"}, "a"},
		"an entry without any name": {[]storage.SigningCredentialStore{former, smaller}, []string{""}, "m"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			credential, err := NewKeyMaterialService(tc.stores, nil, nil, nil).GetSigningCredentials(context.Background(), tc.allowed)
			if err != nil {
				t.Fatal(err)
			}
			if credential.Kid != tc.want {
				t.Errorf("selected %q, want %q", credential.Kid, tc.want)
			}
		})
	}
}

func TestKeyMaterialServiceAutoManagerSelection(t *testing.T) {
	t.Parallel()

	manager := enabledManager(keymgmt.NewMemoryRecordStore())

	// Host signing store must be ignored when the manager is enabled.
	svc := NewKeyMaterialService(
		[]storage.SigningCredentialStore{fakeSigningStore{credential: hostCredential(t, "RS256", "host")}},
		nil, manager, nil,
	)

	credential, err := svc.GetSigningCredentials(context.Background(), nil)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if credential.Algorithm != keymgmt.AlgES256 {
		t.Fatalf("selected algorithm %q, want ES256 from the auto manager", credential.Algorithm)
	}
	if credential.Kid == "host" {
		t.Fatal("host signing store must not participate when the manager is enabled")
	}

	// The manager's allowed set intersected with a disjoint request is empty.
	if _, err := svc.GetSigningCredentials(context.Background(), []string{"RS256"}); err == nil {
		t.Fatal("expected empty-intersection error against the manager allowed set")
	}
}

func TestRestrictSigningAlgorithms(t *testing.T) {
	t.Parallel()

	host := func() *KeyMaterialService {
		return NewKeyMaterialService([]storage.SigningCredentialStore{
			fakeSigningStore{credential: hostCredential(t, "RS256", "kid-a")},
			fakeSigningStore{},
			fakeSigningStore{credential: hostCredential(t, "ES256", "kid-b")},
		}, nil, nil, nil)
	}
	only := func(algorithms ...string) func(string) bool {
		return func(algorithm string) bool { return slices.Contains(algorithms, algorithm) }
	}
	for name, tc := range map[string]struct {
		service   *KeyMaterialService
		permitted func(string) bool
		requested []string
		// want is the kid of the selected credential; empty means an error.
		want string
		all  int
	}{
		"host, unrestricted":                         {service: host(), want: "kid-a", all: 2},
		"host, preferred credential refused":         {service: host(), permitted: only("ES256"), want: "kid-b", all: 1},
		"host, every credential refused":             {service: host(), permitted: only("PS256"), all: 0},
		"host, request for a refused algorithm only": {service: host(), permitted: only("ES256"), requested: []string{"RS256"}, all: 1},
		"key manager, refused": {
			service:   NewKeyMaterialService(nil, nil, enabledManager(keymgmt.NewMemoryRecordStore()), nil),
			permitted: only("PS256"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.service.RestrictSigningAlgorithms(tc.permitted)
			credential, err := tc.service.GetSigningCredentials(context.Background(), tc.requested)
			switch {
			case tc.want == "" && err == nil:
				t.Errorf("selected %q, want an error", credential.Kid)
			case tc.want != "" && (err != nil || credential.Kid != tc.want):
				t.Errorf("selected %v, %v; want %q", credential, err, tc.want)
			}
			all, err := tc.service.GetAllSigningCredentials(context.Background())
			if err != nil || len(all) != tc.all {
				t.Errorf("%d credentials, %v; want %d", len(all), err, tc.all)
			}
		})
	}

	// The answer may change between two reads, and nil lifts the restriction.
	service, permitted := host(), "ES256"
	service.RestrictSigningAlgorithms(func(algorithm string) bool { return algorithm == permitted })
	for _, algorithm := range []string{"ES256", "RS256"} {
		permitted = algorithm
		if credential, err := service.GetSigningCredentials(context.Background(), nil); err != nil || credential.Algorithm != algorithm {
			t.Errorf("selected %v, %v; want %s", credential, err, algorithm)
		}
	}
	service.RestrictSigningAlgorithms(nil)
	if all, err := service.GetAllSigningCredentials(context.Background()); err != nil || len(all) != 2 {
		t.Errorf("%d credentials without a restriction, %v; want 2", len(all), err)
	}
}

func TestRestrictKeysLeavesOutCredentials(t *testing.T) {
	t.Parallel()

	service := NewKeyMaterialService([]storage.SigningCredentialStore{
		fakeSigningStore{credential: hostCredential(t, "RS256", "refused")},
		fakeSigningStore{},
		fakeSigningStore{credential: hostCredential(t, "RS256", "next")},
		fakeSigningStore{credential: hostCredential(t, "ES256", "other algorithm")},
	}, nil, nil, nil)
	var asked []string
	service.RestrictSigningAlgorithms(func(algorithm string) bool { return algorithm != "ES256" })
	service.RestrictKeys(func(credential *tokens.SigningCredentials) bool {
		asked = append(asked, credential.Kid)
		return credential.Kid != "refused"
	}, nil)

	if credential, err := service.GetSigningCredentials(context.Background(), nil); err != nil || credential.Kid != "next" {
		t.Errorf("selected %v, %v; want next", credential, err)
	}
	if !slices.Equal(asked, []string{"refused", "next"}) {
		t.Errorf("asked about %q, want only the permitted algorithms", asked)
	}
	if all, err := service.GetAllSigningCredentials(context.Background()); err != nil || len(all) != 1 {
		t.Errorf("%d credentials, %v; want 1", len(all), err)
	}

	service.RestrictKeys(func(*tokens.SigningCredentials) bool { return false }, nil)
	if credential, err := service.GetSigningCredentials(context.Background(), nil); err == nil {
		t.Errorf("selected %q, want an error", credential.Kid)
	}
	service.RestrictKeys(nil, nil)
	if credential, err := service.GetSigningCredentials(context.Background(), nil); err != nil || credential.Kid != "refused" {
		t.Errorf("selected %v, %v without a restriction; want the first", credential, err)
	}

	// Automatically managed keys are asked about as well.
	managed := NewKeyMaterialService(nil, nil, enabledManager(keymgmt.NewMemoryRecordStore()), nil)
	managed.RestrictKeys(func(*tokens.SigningCredentials) bool { return false }, func(*core_models.SecurityKeyInfo) bool { return false })
	if _, err := managed.GetSigningCredentials(context.Background(), nil); err == nil {
		t.Error("a refused key of the key manager signs")
	}
	if keys, err := managed.GetValidationKeys(context.Background()); err != nil || len(keys) != 0 {
		t.Errorf("%d keys of the key manager, %v; want none", len(keys), err)
	}
}

func TestRestrictKeysLeavesOutValidationKeys(t *testing.T) {
	t.Parallel()

	refused := &core_models.SecurityKeyInfo{SigningAlgorithm: "none", KeyId: "shared"}
	good := &core_models.SecurityKeyInfo{SigningAlgorithm: "ES256", KeyId: "shared"}
	service := NewKeyMaterialService(nil, []storage.ValidationKeysStore{
		fakeValidationStore{keys: []*core_models.SecurityKeyInfo{nil, refused}},
		fakeValidationStore{keys: []*core_models.SecurityKeyInfo{good}},
	}, nil, nil)
	service.RestrictKeys(nil, func(key *core_models.SecurityKeyInfo) bool { return key.SigningAlgorithm != "none" })
	if keys, err := service.GetValidationKeys(context.Background()); err != nil || len(keys) != 1 || keys[0] != good {
		t.Errorf("keys %v, %v; want the usable key of the shared key id", keys, err)
	}
	service.RestrictKeys(nil, func(*core_models.SecurityKeyInfo) bool { return false })
	if keys, err := service.GetValidationKeys(context.Background()); err != nil || keys == nil || len(keys) != 0 {
		t.Errorf("keys %v, %v; want an empty list", keys, err)
	}
}

func TestKeyMaterialServiceValidationErrorIsolation(t *testing.T) {
	t.Parallel()

	good := &core_models.SecurityKeyInfo{SigningAlgorithm: "ES256", KeyId: "good"}
	svc := NewKeyMaterialService(nil, []storage.ValidationKeysStore{
		fakeValidationStore{err: errors.New("store down")},
		fakeValidationStore{keys: []*core_models.SecurityKeyInfo{good}},
	}, nil, nil)

	keys, err := svc.GetValidationKeys(context.Background())
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	if len(keys) != 1 || keys[0].KeyId != "good" {
		t.Fatalf("isolation failed: got %d keys", len(keys))
	}
}

func TestKeyMaterialServiceValidationDeduplicatesKeyId(t *testing.T) {
	t.Parallel()

	dup := &core_models.SecurityKeyInfo{SigningAlgorithm: "ES256", KeyId: "dup"}
	svc := NewKeyMaterialService(nil, []storage.ValidationKeysStore{
		fakeValidationStore{keys: []*core_models.SecurityKeyInfo{dup}},
		fakeValidationStore{keys: []*core_models.SecurityKeyInfo{dup}},
	}, nil, nil)

	keys, err := svc.GetValidationKeys(context.Background())
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("duplicate key id not omitted: got %d keys", len(keys))
	}
}

func TestKeyMaterialServiceValidationFailsClosedWhenNothingSurvives(t *testing.T) {
	t.Parallel()

	svc := NewKeyMaterialService(nil, []storage.ValidationKeysStore{
		fakeValidationStore{err: errors.New("store down")},
	}, nil, nil)

	if _, err := svc.GetValidationKeys(context.Background()); err == nil {
		t.Fatal("expected fail-closed error when every source errored")
	}
}
