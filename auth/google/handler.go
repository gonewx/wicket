// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package google

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/oauth"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
	claimspkg "github.com/gonewx/wicket/claims"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/utils"
)

// maxUserInformationBytes bounds the userinfo response body read by CreateTicket.
const maxUserInformationBytes = 1 << 20

type Handler struct {
	*oauthcore.Handler[*Options]
}

func NewHandler(
	opts optspkg.OptionsMonitor[*Options],
	logger *slog.Logger,
	clock services.SystemClock,
) *Handler {
	h := &Handler{}
	h.Handler = oauthcore.NewHandler[*Options](opts, logger, clock)
	h.Handler.Override(h)
	return h
}

func (h *Handler) CreateTicket(identity *claimspkg.ClaimsIdentity, properties *auth.Properties, tokens *oauth.TokenResponse) (*auth.Ticket, error) {
	req, err := http.NewRequest(http.MethodGet, h.Options.UserInformationEndpoint(), nil)
	if err != nil {
		return nil, fmt.Errorf("google: creating user information request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)

	resp, err := oauthcore.SendBackchannel(h.Request().Context(), h.Options.Backchannel(), req)
	if err != nil {
		return nil, fmt.Errorf("google: retrieving user information: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("google: retrieving user information failed with status %d", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInformationBytes+1))
	if err != nil {
		return nil, fmt.Errorf("google: reading user information: %w", err)
	}
	if len(payload) > maxUserInformationBytes {
		return nil, fmt.Errorf("google: user information response exceeds %d bytes", maxUserInformationBytes)
	}
	if err := validateUserInformation(payload); err != nil {
		return nil, err
	}
	ctx, err := oauthcore.NewCreatingTicketContext(claimspkg.NewClaimsPrincipal(
		claimspkg.WithClaimsPrincipalIdentity(identity),
	), properties, h.Request(), h.Response(), h.Scheme, h.Options, h.Options.Backchannel(), tokens, string(payload))
	if err != nil {
		return nil, fmt.Errorf("google: creating ticket context: %w", err)
	}
	ctx.RunClaimActions()
	if err := h.Events().CreatingTicket(ctx); err != nil {
		return nil, fmt.Errorf("google: creating ticket event: %w", err)
	}

	// The NameIdentifier is checked on the mapped principal rather than on the
	// raw payload so the claim actions (and any host remapping) decide its source.
	nameIdentifier := ctx.Principal.FindFirst(claimspkg.NameIdentifier)
	if nameIdentifier == nil {
		return nil, errors.New("google: user information yields no user id")
	}
	if id, ok := nameIdentifier.Value.(string); !ok || strings.TrimSpace(id) == "" {
		return nil, errors.New("google: user information yields an empty user id")
	}

	return auth.NewTicket(ctx.Principal, h.Scheme.Name, ctx.Properties()), nil
}

// validateUserInformation rejects userinfo payloads that are empty or are not
// a JSON object. The user id itself is checked on the mapped principal.
func validateUserInformation(payload []byte) error {
	if len(bytes.TrimSpace(payload)) == 0 {
		return errors.New("google: user information response is empty")
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		return fmt.Errorf("google: user information response is not a JSON object: %w", err)
	}
	if document == nil {
		return errors.New("google: user information response is not a JSON object")
	}
	return nil
}

func (h *Handler) BuildChallengeUrl(properties *auth.Properties, redirectUri string) (string, error) {
	authorizationEndpoint := h.Options.AuthorizationEndpoint()

	ep, err := url.Parse(authorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("google: parsing authorization endpoint: %w", err)
	}
	if ep.Scheme == "" || ep.Host == "" {
		return "", fmt.Errorf("google: authorization endpoint %q must be an absolute URL", authorizationEndpoint)
	}

	parameters := ep.Query()
	parameters.Add("response_type", "code")
	parameters.Add("client_id", h.Options.ClientId())
	parameters.Add("redirect_uri", redirectUri)

	scope := h.Options.Scope()
	if err := addQueryStringWithFormatter(parameters, properties, oauth.ScopeKey, h.formatScope, &scope); err != nil {
		return "", err
	}

	if err := addQueryString(parameters, properties, AccessTypeKey, h.Options.AccessType); err != nil {
		return "", err
	}

	for _, name := range []string{ApprovalPromptKey, PromptParameterKey, LoginHintKey} {
		if err := addQueryString[string](parameters, properties, name, nil); err != nil {
			return "", err
		}
	}

	if err := addQueryStringWithFormatter(parameters, properties, IncludeGrantedScopesKey, func(v bool) *string {
		var result string
		if v {
			result = "true"
		} else {
			result = "false"
		}
		return &result
	}, nil); err != nil {
		return "", err
	}

	// PKCE https://tools.ietf.org/html/rfc7636#section-4.2, mirrors the base
	// handler's BuildChallengeUrl; the verifier is redeemed by ExchangeCode.
	if h.Options.UsePkce() {
		verifierBytes, err := utils.CreateRandomKey(32)
		if err != nil {
			return "", fmt.Errorf("google: generating pkce code verifier: %w", err)
		}

		codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes)

		// Store this for use during the code redemption.
		properties.SetString(oauth.CodeVerifierKey, &codeVerifier)

		hasher := sha256.New()
		hasher.Write([]byte(codeVerifier))
		challengeBytes := hasher.Sum(nil)
		codeChallenge := base64.RawURLEncoding.EncodeToString(challengeBytes)

		parameters[oauth.CodeChallengeKey] = []string{codeChallenge}
		parameters[oauth.CodeChallengeMethodKey] = []string{oauth.CodeChallengeMethodS256}
	}

	state, err := h.Options.StateDataFormat().Protect(properties)
	if err != nil {
		return "", fmt.Errorf("google: protecting state: %w", err)
	}
	parameters["state"] = []string{state}

	ep.RawQuery = parameters.Encode()

	return ep.String(), nil
}

// addQueryStringWithFormatter writes the named parameter from, in order, the
// typed challenge parameter, the properties item, then defaultValue. A typed
// parameter that is present but not of type T is a caller bug and is reported
// rather than silently dropped.
func addQueryStringWithFormatter[T any](queryStrings url.Values, properties *auth.Properties, name string, formatter func(T) *string, defaultValue *T) error {
	var value *string
	if raw := properties.GetParameter(name); raw != nil {
		parameterValue, ok := raw.(T)
		if !ok {
			var want T
			return fmt.Errorf("google: parameter %q has type %T, want %T", name, raw, want)
		}
		value = formatter(parameterValue)
	} else {
		if v, ok := properties.Items[name]; !ok {
			if defaultValue != nil {
				value = formatter(*defaultValue)
			}
		} else {
			value = &v
		}
	}

	delete(properties.Items, name)

	if value != nil {
		queryStrings[name] = []string{*value}
	}
	return nil
}

func addQueryString[T any](queryStrings url.Values, properties *auth.Properties, name string, defaultValue *T) error {
	return addQueryStringWithFormatter[T](queryStrings, properties, name, func(v T) *string {
		result := fmt.Sprintf("%v", v)
		return &result
	}, defaultValue)
}

func (h *Handler) formatScope(scope []string) *string {
	r := h.Handler.FormatScope(scope)
	return &r
}
