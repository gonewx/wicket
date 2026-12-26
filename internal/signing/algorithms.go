// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signing

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// ErrIncompatibleResources reports API resources that accept no common signing
// algorithm. It is the invalid_target of both endpoints that issue access
// tokens (RFC 8707 section 2).
var ErrIncompatibleResources = errors.Join(wicket.TokenErrorsInvalidTarget, wicket.AuthorizeErrorsInvalidTarget)

// AccessTokenAlgorithms returns the algorithms every one of resources accepts
// for a JWT access token of the client. A resource that lists none accepts any;
// without a list the result is empty and imposes no limit. When there is no
// common algorithm it logs the lists, as the endpoints answer the client
// without a trace of the reason, and returns ErrIncompatibleResources.
func AccessTokenAlgorithms(logger *slog.Logger, clientId string, resources []*storage_models.ApiResource) ([]string, error) {
	var common, lists []string
	for _, resource := range resources {
		if resource == nil || resource.Resource == nil {
			continue
		}
		listed := slices.DeleteFunc(slices.Clone(resource.AllowedAccessTokenSigningAlgorithms), func(algorithm string) bool { return algorithm == "" })
		if len(listed) == 0 {
			continue
		}
		if len(lists) == 0 {
			common = listed
		} else {
			common = slices.DeleteFunc(common, func(algorithm string) bool { return !slices.Contains(listed, algorithm) })
		}
		lists = append(lists, fmt.Sprintf("%s: %s", resource.Name, strings.Join(listed, " ")))
	}
	if len(lists) > 0 && len(common) == 0 {
		if logger != nil {
			logger.Warn("access token refused: its API resources accept no common signing algorithm",
				slog.String("clientId", clientId), slog.Any("apiResources", lists))
		}
		return nil, ErrIncompatibleResources
	}
	return common, nil
}
