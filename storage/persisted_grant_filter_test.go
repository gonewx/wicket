// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storage

import "testing"

func TestPersistedGrantFilterValidate(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		filter  *PersistedGrantFilter
		wantErr string
	}{
		"client id only":        {filter: &PersistedGrantFilter{ClientId: "c"}},
		"client ids only":       {filter: &PersistedGrantFilter{ClientIds: []string{"c"}}},
		"type only":             {filter: &PersistedGrantFilter{Type: "t"}},
		"types only":            {filter: &PersistedGrantFilter{Types: []string{"t"}}},
		"subject id only":       {filter: &PersistedGrantFilter{SubjectId: "s"}},
		"session id only":       {filter: &PersistedGrantFilter{SessionId: "sid"}},
		"empty client ids only": {filter: &PersistedGrantFilter{ClientIds: []string{}}, wantErr: "No filter values set"},
		"empty types only":      {filter: &PersistedGrantFilter{Types: []string{}}, wantErr: "No filter values set"},
		"empty slices only":     {filter: &PersistedGrantFilter{ClientIds: []string{}, Types: []string{}}, wantErr: "No filter values set"},
		"no values":             {filter: &PersistedGrantFilter{}, wantErr: "No filter values set"},
		"nil receiver":          {filter: nil, wantErr: "PersistedGrantFilter is nil"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tc.filter.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("Validate() = %v, want error %q", err, tc.wantErr)
			}
		})
	}
}
