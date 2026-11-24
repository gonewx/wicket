// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package oauth

import "github.com/gonewx/wicket/auth"

const (
	ScopeKey = "scope"
)

type ChallengeProperties struct {
	*auth.Properties
}

func NewChallengeProperties() *ChallengeProperties {
	return &ChallengeProperties{
		Properties: auth.NewProperties(),
	}
}

// Scope returns the scopes stored under ScopeKey, or nil when the key is unset or holds a value that is not a []string.
func (cp *ChallengeProperties) Scope() []string {
	v, _ := cp.GetParameter(ScopeKey).([]string)
	return v
}

func (cp *ChallengeProperties) SetScope(scopes []string) {
	cp.SetParameter(ScopeKey, scopes)
}
