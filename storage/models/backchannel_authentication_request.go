// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"time"

	"github.com/gonewx/wicket/claims"
)

type BackchannelAuthenticationRequestStatus string

const (
	BackchannelAuthenticationRequestStatusPending  BackchannelAuthenticationRequestStatus = "pending"
	BackchannelAuthenticationRequestStatusApproved BackchannelAuthenticationRequestStatus = "approved"
	BackchannelAuthenticationRequestStatusDenied   BackchannelAuthenticationRequestStatus = "denied"
	BackchannelAuthenticationRequestStatusConsumed BackchannelAuthenticationRequestStatus = "consumed"
)

type BackchannelAuthenticationRequest struct {
	RequestId string
	ClientId  string
	// SubjectId usually holds the login_hint the client sent; the user
	// validator may have rewritten it, and it is empty for a request made with
	// another hint. It does not identify the user and must not be used to
	// match requests by user: GrantSubjectId does that.
	SubjectId             string
	Subject               *claims.ClaimsPrincipal
	RequestedScopes       []string
	RequestedResourceGaps []string
	DeliveryMode          string
	BindingMessage        string
	// UserCode is always empty: the user code is a lasting secret of the user
	// and is not stored.
	//
	// Deprecated: Check the user code in the validator set with
	// di.ServerConfig.SetBackchannelAuthenticationUserValidator.
	UserCode        string
	RequestedExpiry int
	// RequestObject is always empty: a request object can hold the user code
	// and the notification token and is not stored.
	//
	// Deprecated: Call di.ServerConfig.RequireAsymmetricRequestObjects to have
	// request objects verified.
	RequestObject              string
	Status                     BackchannelAuthenticationRequestStatus
	Version                    int // Version guards concurrent updates; the store sets it.
	CreationTime               time.Time
	ExpirationTime             time.Time
	PollInterval               int
	LastPollTime               *time.Time
	ClientNotificationToken    string
	ClientNotificationEndpoint string
}
