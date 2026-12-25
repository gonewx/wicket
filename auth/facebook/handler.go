// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package facebook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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

// CreateTicket Creates an Ticket from the specified tokens.
func (h *Handler) CreateTicket(identity *claimspkg.ClaimsIdentity, properties *auth.Properties, tokens *oauth.TokenResponse) (*auth.Ticket, error) {
	endpoint, err := url.Parse(h.Options.UserInformationEndpoint())
	if err != nil {
		return nil, fmt.Errorf("facebook: parsing user information endpoint: %w", err)
	}

	if tokens == nil || strings.TrimSpace(tokens.AccessToken) == "" {
		return nil, errors.New("facebook: access token must be provided to retrieve user information")
	}

	query := endpoint.Query()
	query.Set("access_token", tokens.AccessToken)
	// An appsecret_time carried by a custom endpoint belongs to its stale proof;
	// the proof computed here covers the access token only.
	query.Del("appsecret_time")

	if h.Options.SendAppSecretProof {
		query.Set("appsecret_proof", h.generateAppSecretProof(tokens.AccessToken))
	} else {
		// A proof carried by a custom endpoint was computed for another token.
		query.Del("appsecret_proof")
	}

	if fields := h.Options.Fields(); len(fields) > 0 && query.Get("fields") == "" {
		query.Set("fields", strings.Join(fields, ","))
	}

	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequest(http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("facebook: creating user information request: %w", err)
	}

	resp, err := oauthcore.SendBackchannel(h.Request().Context(), h.Options.Backchannel(), req)
	if err != nil {
		return nil, fmt.Errorf("facebook: retrieving user information: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("facebook: retrieving user information failed with status %d", resp.StatusCode)
	}

	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInformationBytes+1))
	if err != nil {
		return nil, fmt.Errorf("facebook: reading user information: %w", err)
	}
	if len(payload) > maxUserInformationBytes {
		return nil, fmt.Errorf("facebook: user information response exceeds %d bytes", maxUserInformationBytes)
	}

	ctx, err := oauthcore.NewCreatingTicketContext(claimspkg.NewClaimsPrincipal(
		claimspkg.WithClaimsPrincipalIdentity(identity),
	), properties, h.Request(), h.Response(), h.Scheme, h.Options, h.Options.Backchannel(), tokens, string(payload))
	if err != nil {
		return nil, fmt.Errorf("facebook: creating ticket context: %w", err)
	}
	ctx.RunClaimActions()
	if err := h.Events().CreatingTicket(ctx); err != nil {
		return nil, fmt.Errorf("facebook: creating ticket event: %w", err)
	}

	// The NameIdentifier is checked on the mapped principal rather than on the
	// raw payload so the claim actions (and any host remapping) decide its source.
	nameIdentifier := ctx.Principal.FindFirst(claimspkg.NameIdentifier)
	if nameIdentifier == nil {
		return nil, errors.New("facebook: user information yields no user id")
	}
	if id, ok := nameIdentifier.Value.(string); !ok || strings.TrimSpace(id) == "" {
		return nil, errors.New("facebook: user information yields an empty user id")
	}

	return auth.NewTicket(ctx.Principal, h.Scheme.Name, ctx.Properties()), nil
}

// generateAppSecretProof returns the lowercase hex HMAC-SHA256 of the access token keyed by the app secret.
// See https://developers.facebook.com/docs/graph-api/securing-requests/#appsecret_proof.
func (h *Handler) generateAppSecretProof(accessToken string) string {
	mac := hmac.New(sha256.New, []byte(h.Options.AppSecret()))
	mac.Write([]byte(accessToken))
	return hex.EncodeToString(mac.Sum(nil))
}

// FormatScope joins scopes with commas, the separator Facebook expects instead of the OAuth2 space.
func (h *Handler) FormatScope(scopes []string) string {
	return strings.Join(scopes, ",")
}
