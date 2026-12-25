// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"context"
	"maps"
	"net/http"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/storage"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// LogoutTarget names whom a logout request is about.
type LogoutTarget struct {
	// SubjectId is the subject to sign out, empty when it is not known.
	SubjectId string
	// HintSessionId is the session the id_token_hint was issued in. It is
	// nil when there is nothing to compare, and empty when the hint should
	// name a session but does not.
	HintSessionId *string
}

// SubjectEndSessionResult is an EndSessionResult whose logout message names
// its target, so that the logout page can compare it with its own request.
// The message holds the post logout redirect URI as requested and the state
// apart from it.
type SubjectEndSessionResult struct {
	result *validators_models.EndSessionValidationResult
	target LogoutTarget
}

func NewSubjectEndSessionResult(result *validators_models.EndSessionValidationResult, target LogoutTarget) *SubjectEndSessionResult {
	return &SubjectEndSessionResult{result: result, target: target}
}

func (r *SubjectEndSessionResult) Execute(w http.ResponseWriter, request *http.Request) error {
	if r.result.Error != nil || r.result.ValidatedRequest == nil {
		return NewEndSessionResult(r.result).Execute(w, request)
	}

	// Building the message removes parameters from the request it is given:
	// work on a copy.
	validated := *r.result.ValidatedRequest
	if validated.ValidatedRequest != nil {
		inner := *validated.ValidatedRequest
		inner.Raw = maps.Clone(inner.Raw)
		validated.ValidatedRequest = &inner
	}
	result := *r.result
	result.ValidatedRequest = &validated

	redirect := NewEndSessionResult(&result)
	redirect.logoutMessageStore = subjectLogoutMessageStore{
		MessageStore: godi.GetRequired[storage.MessageStore[messages.LogoutMessage]](hosting.ScopeFrom(request.Context())),
		request:      &validated,
		target:       r.target,
	}
	return redirect.Execute(w, request)
}

// subjectLogoutMessageStore completes the logout message of request with its
// target before it is written.
type subjectLogoutMessageStore struct {
	storage.MessageStore[messages.LogoutMessage]
	request *validators_models.ValidatedEndSessionRequest
	target  LogoutTarget
}

func (s subjectLogoutMessageStore) Write(ctx context.Context, message *messages.Message[*messages.LogoutMessage]) (string, error) {
	logout := *message.Data
	logout.SubjectId = s.target.SubjectId
	logout.PostLogoutRedirectUri = s.request.PostLogOutUri

	parameters := maps.Clone(logout.Parameters)
	if parameters == nil {
		parameters = map[string][]string{}
	}
	if s.request.State != "" {
		parameters[wicket.EndSessionRequestState] = []string{s.request.State}
	}
	// The request may carry a parameter of this name.
	delete(parameters, messages.LogoutHintSessionParameter)
	if s.target.HintSessionId != nil {
		parameters[messages.LogoutHintSessionParameter] = []string{*s.target.HintSessionId}
	}
	logout.Parameters = parameters

	return s.MessageStore.Write(ctx, messages.NewMessageWithCreated(&logout, message.Created))
}
