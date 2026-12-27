// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// TestUserInfoSubjectWithTheDPoPScheme is the check of the sub claim on the
// path that does not go through the bearer scheme.
func TestUserInfoSubjectWithTheDPoPScheme(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	s.storeUserInfoReference("bound", time.Now(), map[string]any{"jkt": key.thumbprint()})
	profile := &integration_common.SubjectAddingProfile{ProfileService: s.pipeline.Profile}
	s.pipeline.Profile = profile
	for name, test := range integration_common.AddedSubjects(subjectId) {
		t.Run(name, func(t *testing.T) {
			profile.Subjects = test.Subjects
			got := s.dpopCall(key, "bound")
			if test.Accepted {
				requireUserInfo(t, name, got)
				return
			}
			require.Equal(t, http.StatusInternalServerError, got.status, got.body)
			require.Equal(t, "Internal Server Error\n", got.body)
		})
	}
}
