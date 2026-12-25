// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	// backchannelAuthenticationNotificationFailureMessage is the message of
	// the Error record written when the ping notification of a decided request
	// fails.
	backchannelAuthenticationNotificationFailureMessage = "Backchannel authentication request notification failed"
	// backchannelAuthenticationDecisionAttempts bounds how often a decision
	// is written again after a version conflict.
	backchannelAuthenticationDecisionAttempts = 8
)

// BackchannelAuthenticationDecisionService is the default
// services.BackchannelAuthenticationDecisionService. It is transient: it reads
// the notification client of the host when it is resolved. What it has in
// flight is registered with deliveries, which outlives it.
type BackchannelAuthenticationDecisionService struct {
	requests      storage.BackchannelAuthenticationRequestStore
	clients       storage.ClientStore
	resources     validators.ResourceValidator
	notifications services.BackchannelAuthenticationNotificationService
	deliveries    *BackchannelAuthenticationDeliveries
	clock         services.SystemClock
	logger        *slog.Logger
}

var _ services.BackchannelAuthenticationDecisionService = (*BackchannelAuthenticationDecisionService)(nil)

// NewBackchannelAuthenticationDecisionService returns a decision service whose
// decisions and notifications deliveries keeps track of. A nil logger records
// nothing.
func NewBackchannelAuthenticationDecisionService(
	requests storage.BackchannelAuthenticationRequestStore,
	clients storage.ClientStore,
	resources validators.ResourceValidator,
	notifications services.BackchannelAuthenticationNotificationService,
	deliveries *BackchannelAuthenticationDeliveries,
	clock services.SystemClock,
	logger *slog.Logger,
) *BackchannelAuthenticationDecisionService {
	return &BackchannelAuthenticationDecisionService{
		requests:      requests,
		clients:       clients,
		resources:     resources,
		notifications: notifications,
		deliveries:    deliveries,
		clock:         clock,
		logger:        logger,
	}
}

func (s *BackchannelAuthenticationDecisionService) Approve(ctx context.Context, requestID string, subject *claims.ClaimsPrincipal, scopes []string) error {
	return s.decide(ctx, requestID, func(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
		if subject != nil {
			request.Subject = subject
		}
		if request.GrantSubjectId() == "" {
			return services.ErrBackchannelAuthenticationSubjectRequired
		}
		if err := s.narrow(ctx, request, scopes); err != nil {
			return err
		}
		request.Status = storage_models.BackchannelAuthenticationRequestStatusApproved
		return nil
	})
}

func (s *BackchannelAuthenticationDecisionService) Deny(ctx context.Context, requestID string) error {
	return s.decide(ctx, requestID, func(_ context.Context, request *storage_models.BackchannelAuthenticationRequest) error {
		request.Status = storage_models.BackchannelAuthenticationRequestStatusDenied
		return nil
	})
}

// decide writes what settle makes of the pending request and notifies its
// client in the background. The registration made on entry covers both.
func (s *BackchannelAuthenticationDecisionService) decide(ctx context.Context, requestID string, settle func(context.Context, *storage_models.BackchannelAuthenticationRequest) error) error {
	if !s.deliveries.begin() {
		return services.ErrBackchannelAuthenticationDecisionServiceClosed
	}
	handedOver := false
	defer func() {
		if !handedOver {
			s.deliveries.end()
		}
	}()

	writeCtx, cancel := s.deliveries.bind(ctx)
	defer cancel()
	decided, err := s.write(writeCtx, requestID, settle)
	if err != nil {
		return err
	}
	if decided.DeliveryMode != wicket.BackchannelTokenDeliveryModesPing {
		return nil
	}
	handedOver = true
	go func() {
		defer s.deliveries.end()
		s.notify(context.WithoutCancel(ctx), decided)
	}()
	return nil
}

// write reads the request, applies settle to a copy and writes it under the
// version that was read, again after a version conflict: a poll advances the
// version of a pending request too.
func (s *BackchannelAuthenticationDecisionService) write(ctx context.Context, requestID string, settle func(context.Context, *storage_models.BackchannelAuthenticationRequest) error) (*storage_models.BackchannelAuthenticationRequest, error) {
	for attempt := 1; ; attempt++ {
		current, err := s.requests.FindBackchannelAuthenticationRequest(ctx, requestID)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, storage.ErrNotFound
		}
		if err != nil {
			return nil, storeerr.Wrap("find backchannel authentication request", err)
		}
		if current == nil {
			return nil, storage.ErrNotFound
		}
		if current.Status != storage_models.BackchannelAuthenticationRequestStatusPending {
			return nil, services.ErrBackchannelAuthenticationRequestSettled
		}
		if !current.ExpirationTime.IsZero() && current.ExpirationTime.Before(s.clock.Now()) {
			return nil, services.ErrBackchannelAuthenticationRequestExpired
		}
		decided := *current
		if err := settle(ctx, &decided); err != nil {
			return nil, err
		}
		err = s.requests.UpdateBackchannelAuthenticationRequest(ctx, requestID, &decided, current.Version)
		if err == nil {
			return &decided, nil
		}
		if errors.Is(err, storage.ErrNotFound) {
			return nil, storage.ErrNotFound
		}
		if !errors.Is(err, storage.ErrVersionConflict) || attempt == backchannelAuthenticationDecisionAttempts {
			return nil, storeerr.Wrap("update backchannel authentication request", err)
		}
	}
}

// narrow reduces the scopes of request to the approved ones, and its resources
// to those that still have one of them. An approval of every scope leaves the
// request as it is.
func (s *BackchannelAuthenticationDecisionService) narrow(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest, approved []string) error {
	if len(approved) == 0 {
		return services.ErrBackchannelAuthenticationScopesInvalid
	}
	for _, scope := range approved {
		if !slices.Contains(request.RequestedScopes, scope) {
			return services.ErrBackchannelAuthenticationScopesInvalid
		}
	}
	kept := utils.Where(utils.Distinct(request.RequestedScopes), func(scope string) bool { return slices.Contains(approved, scope) })
	if slices.Contains(request.RequestedScopes, wicket.StandardScopesOpenId) && !slices.Contains(kept, wicket.StandardScopesOpenId) {
		return services.ErrBackchannelAuthenticationScopesInvalid
	}
	if len(kept) == len(utils.Distinct(request.RequestedScopes)) {
		return nil
	}
	if len(request.RequestedResourceGaps) > 0 {
		resources, err := s.reachable(ctx, request, kept)
		if err != nil {
			return err
		}
		request.RequestedResourceGaps = resources
	}
	request.RequestedScopes = kept
	return nil
}

// reachable returns the requested resources that have one of scopes, or nil
// when none has and scopes belong to no other API resource either. An empty
// list does not restrict the token, so scopes that belong only to a resource
// the client did not request are refused.
func (s *BackchannelAuthenticationDecisionService) reachable(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest, scopes []string) ([]string, error) {
	client, err := extensions.FindEnabledClientById(ctx, s.clients, request.ClientId)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, storeerr.Wrap("find backchannel authentication client", err)
	}
	validate := func(resources []string) (*validators_models.ResourceValidationResult, error) {
		validation, err := s.resources.ValidateRequestedResources(ctx, &validators_models.ResourceValidationRequest{
			Client:       client,
			Scopes:       scopes,
			ResourceGaps: resources,
		})
		if err != nil {
			return nil, storeerr.Wrap("validate approved scopes", err)
		}
		if validation == nil || validation.Resources == nil {
			return nil, errors.New("validate approved scopes: no result")
		}
		return validation, nil
	}

	validation, err := validate(request.RequestedResourceGaps)
	if err != nil {
		return nil, err
	}
	if len(validation.InvalidScopes) > 0 {
		// The client may no longer have one of the scopes. The token endpoint
		// refuses the redemption with invalid_scope.
		return request.RequestedResourceGaps, nil
	}
	kept := utils.Where(request.RequestedResourceGaps, func(resource string) bool {
		return !slices.Contains(validation.InvalidResourceGaps, resource)
	})
	if len(kept) > 0 {
		return kept, nil
	}
	// The result above names no API resource whatever the scopes belong to,
	// since every requested one was dropped. Only a validation without
	// resources tells whether they belong to another.
	validation, err = validate(nil)
	if err != nil {
		return nil, err
	}
	if len(validation.Resources.ApiResources()) > 0 {
		return nil, services.ErrBackchannelAuthenticationScopesInvalid
	}
	return nil, nil
}

// notify sends the notification of a decided request. A failure, also a panic
// of a transport or service of the host, is only logged: the decision is
// stored and the client can poll.
func (s *BackchannelAuthenticationDecisionService) notify(ctx context.Context, request *storage_models.BackchannelAuthenticationRequest) {
	ctx, cancel := s.deliveries.bind(ctx)
	defer cancel()
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logNotificationFailure(request, fmt.Errorf("panic: %v", recovered))
		}
	}()
	if err := s.notifications.Notify(ctx, request); err != nil {
		s.logNotificationFailure(request, err)
	}
}

// logNotificationFailure logs err without the request id, token and endpoint
// of request. The default service has redacted its error already; one of the
// host may not have.
func (s *BackchannelAuthenticationDecisionService) logNotificationFailure(request *storage_models.BackchannelAuthenticationRequest, err error) {
	if s.logger == nil {
		return
	}
	s.logger.Error(backchannelAuthenticationNotificationFailureMessage,
		slog.String("clientId", request.ClientId),
		slog.String("error", redactBackchannelAuthenticationNotificationError(err, request).Error()))
}
