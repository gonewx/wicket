// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package userinfo

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	integration_common "github.com/gonewx/wicket/test/integration/common"
)

func TestUserInfoSubjectIsTheOneOfTheToken(t *testing.T) {
	pipeline := newUserInfoPipeline(t)
	token := passwordToken(t, pipeline)
	profile := &integration_common.SubjectAddingProfile{ProfileService: pipeline.Profile}
	pipeline.Profile = profile
	for name, test := range integration_common.AddedSubjects("818727") {
		t.Run(name, func(t *testing.T) {
			profile.Subjects = test.Subjects
			response, body := getUserInfo(t, pipeline, token)
			if !test.Accepted {
				requireFixedServerError(t, response, body)
				return
			}
			require.Equal(t, http.StatusOK, response.StatusCode, body)
			require.Equal(t, "\"818727\"", gjson.Get(body, "sub").Raw)
		})
	}
}
