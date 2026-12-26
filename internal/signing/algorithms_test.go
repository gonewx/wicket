// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signing

import (
	"bytes"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func listing(name string, algorithms ...string) *storage_models.ApiResource {
	resource := storage_models.NewApiResource()
	resource.Name = name
	resource.AllowedAccessTokenSigningAlgorithms = algorithms
	return resource
}

func TestAccessTokenAlgorithms(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		resources []*storage_models.ApiResource
		want      []string
		// conflict is the logged value of the lists; empty means no conflict.
		conflict string
	}{
		"no resource":             {},
		"nil resources":           {resources: []*storage_models.ApiResource{nil, {}, listing("a", "ES384")}, want: []string{"ES384"}},
		"no list":                 {resources: []*storage_models.ApiResource{listing("a"), listing("b")}},
		"empty entries":           {resources: []*storage_models.ApiResource{listing("a", ""), listing("b", "", "ES384")}, want: []string{"ES384"}},
		"a list and no list":      {resources: []*storage_models.ApiResource{listing("a", "ES384", "PS256"), listing("b")}, want: []string{"ES384", "PS256"}},
		"common algorithms":       {resources: []*storage_models.ApiResource{listing("a", "ES384", "PS256", "RS256"), listing("b", "RS256", "ES384")}, want: []string{"ES384", "RS256"}},
		"two of three disagree":   {resources: []*storage_models.ApiResource{listing("a", "ES384"), listing("b"), listing("c", "RS256", "PS256")}, conflict: "[a: ES384 c: RS256 PS256]"},
		"agreement returns later": {resources: []*storage_models.ApiResource{listing("a", "ES384"), listing("b", "RS256"), listing("c", "RS256")}, conflict: "[a: ES384 b: RS256 c: RS256]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			var before [][]string
			for _, resource := range tc.resources {
				if resource != nil {
					before = append(before, slices.Clone(resource.AllowedAccessTokenSigningAlgorithms))
				}
			}
			got, err := AccessTokenAlgorithms(slog.New(slog.NewTextHandler(&logs, nil)), "client", tc.resources)
			if !slices.Equal(got, tc.want) {
				t.Errorf("algorithms %v, want %v", got, tc.want)
			}
			for _, resource := range tc.resources {
				if resource != nil {
					if !slices.Equal(resource.AllowedAccessTokenSigningAlgorithms, before[0]) {
						t.Errorf("the list of %v was changed", before[0])
					}
					before = before[1:]
				}
			}
			if tc.conflict == "" {
				if err != nil || logs.Len() > 0 {
					t.Errorf("error %v, log %q; want neither", err, &logs)
				}
				return
			}
			if !errors.Is(err, ErrIncompatibleResources) || !errors.Is(err, wicket.TokenErrorsInvalidTarget) || !errors.Is(err, wicket.AuthorizeErrorsInvalidTarget) {
				t.Errorf("error %v, want invalid_target of both endpoints", err)
			}
			if n := strings.Count(logs.String(), "\n"); n != 1 || !strings.Contains(logs.String(), "level=WARN") ||
				!strings.Contains(logs.String(), "clientId=client") || !strings.Contains(logs.String(), "apiResources=\""+tc.conflict+"\"") {
				t.Errorf("log %q, want one warning with %s", &logs, tc.conflict)
			}
			if _, err := AccessTokenAlgorithms(nil, "client", tc.resources); !errors.Is(err, ErrIncompatibleResources) {
				t.Errorf("error without a logger %v", err)
			}
		})
	}
}
