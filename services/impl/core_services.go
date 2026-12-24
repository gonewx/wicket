// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/internal/tokenclaims"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/trustedproxy"
	"github.com/gonewx/wicket/utils"
	validators_models "github.com/gonewx/wicket/validators/models"
)

type SystemClock struct{}

func NewSystemClock() SystemClock {
	return SystemClock{}
}

func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}

type ServerUrls struct {
	request *http.Request
	// trustedProxy declares the reverse proxies whose forwarding headers are
	// believed when the origin is derived; nil reads none of them.
	trustedProxy *config_options.TrustedProxyOptions
}

func NewServerUrls(request *http.Request) *ServerUrls {
	return &ServerUrls{request: request}
}

func NewServerUrlsFromAccessor(accessor accessor.HttpContextAccessor) *ServerUrls {
	if accessor == nil {
		return &ServerUrls{}
	}
	return &ServerUrls{request: accessor.Request()}
}

// NewServerUrlsWithOptions is NewServerUrls that also derives the origin from
// the forwarding headers of a trusted reverse proxy, as declared by
// options.TrustedProxy. A nil options or a nil TrustedProxy reads no
// forwarding header.
func NewServerUrlsWithOptions(request *http.Request, options *config_options.WicketOptions) *ServerUrls {
	return &ServerUrls{request: request, trustedProxy: trustedProxyOptionsOf(options)}
}

// NewServerUrlsFromAccessorWithOptions is NewServerUrlsFromAccessor that also
// derives the origin from the forwarding headers of a trusted reverse proxy,
// as declared by options.TrustedProxy.
func NewServerUrlsFromAccessorWithOptions(accessor accessor.HttpContextAccessor, options *config_options.WicketOptions) *ServerUrls {
	urls := NewServerUrlsFromAccessor(accessor)
	urls.trustedProxy = trustedProxyOptionsOf(options)
	return urls
}

func trustedProxyOptionsOf(options *config_options.WicketOptions) *config_options.TrustedProxyOptions {
	if options == nil {
		return nil
	}
	return options.TrustedProxy
}

func (u *ServerUrls) Origin() string {
	if u == nil || u.request == nil {
		return ""
	}
	scheme, host := trustedproxy.Origin(u.request, u.trustedProxy)
	return scheme + "://" + host
}

func (u *ServerUrls) BasePath() string {
	if u == nil || u.request == nil {
		return ""
	}
	return ""
}

func (u *ServerUrls) BaseUrl() string {
	return utils.EnsureTrailingSlash(u.Origin() + u.BasePath())
}

func (u *ServerUrls) GetWicketRelativeUrl(value string) string {
	if strings.HasPrefix(value, "~/") {
		return u.BaseUrl() + strings.TrimLeft(strings.TrimPrefix(value, "~/"), "/")
	}
	if utils.IsUri(value) {
		return value
	}
	return utils.EnsureLeadingSlash(value)
}

type IssuerNameService struct {
	options *config_options.WicketOptions
	request *http.Request
}

func NewIssuerNameService(options *config_options.WicketOptions) *IssuerNameService {
	return &IssuerNameService{options: options}
}

func (s *IssuerNameService) Init(request *http.Request) {
	s.request = request
}

func (s *IssuerNameService) GetCurrent() string {
	if s != nil && s.options != nil && s.options.IssuerUri != "" {
		return strings.TrimRight(s.options.IssuerUri, "/")
	}
	if s == nil {
		return NewServerUrls(nil).Origin()
	}
	return NewServerUrlsWithOptions(s.request, s.options).Origin()
}

type JwtRequestUriHttpClient struct {
	client  *http.Client
	options *config_options.WicketOptions
}

func NewJwtRequestUriHttpClient(client *http.Client, options *config_options.WicketOptions) *JwtRequestUriHttpClient {
	if client == nil {
		client = http.DefaultClient
	}
	return &JwtRequestUriHttpClient{client: client, options: options}
}

// GetJwt fetches a request object from the given request_uri. The response
// body is bounded by the configured JWT input length so a misbehaving server
// cannot amplify memory, and every failure (transport, non-2xx, oversized
// body) surfaces as an error for the caller to classify as invalid_request_uri.
func (c *JwtRequestUriHttpClient) GetJwt(uri string, client *storage_models.Client) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), jwtRequestUriFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return "", fmt.Errorf("build request object fetch: %w", err)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch request object: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("request object fetch returned status %d", resp.StatusCode)
	}

	limit := c.options.InputLengthRestrictions.Jwt
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return "", fmt.Errorf("read request object body: %w", err)
	}
	if len(body) > limit {
		return "", fmt.Errorf("request object body exceeds the %d byte limit", limit)
	}

	return string(body), nil
}

const jwtRequestUriFetchTimeout = 10 * time.Second

type ProfileService struct {
	logger *slog.Logger
}

func NewProfileService(logger *slog.Logger) *ProfileService {
	return &ProfileService{logger: logger}
}

func (s *ProfileService) GetProfileData(ctx *contexts.ProfileDataRequestContext) {}
func (s *ProfileService) IsActive(ctx *contexts.IsActiveContext) {
	if ctx != nil {
		ctx.IsActive = true
	}
}

type ClaimsService struct{}

func NewClaimsService() ClaimsService { return ClaimsService{} }

// GetIdentityTokenClaims returns the authentication claims of subject (sub,
// auth_time, acr, amr) and those the granted identity resources register in
// UserClaims. includeAllIdentityClaims makes no difference.
func (ClaimsService) GetIdentityTokenClaims(subject *claims.ClaimsPrincipal, resources *validators_models.ResourceValidationResult, includeAllIdentityClaims bool, request *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	if subject == nil {
		return nil, nil
	}
	return tokenclaims.ForIdentityToken(subject.Claims(), resources), nil
}

// GetAccessTokenClaims returns the authentication claims of subject (sub,
// auth_time, acr, amr) and those the granted API resources and API scopes
// register in UserClaims.
func (ClaimsService) GetAccessTokenClaims(subject *claims.ClaimsPrincipal, resources *validators_models.ResourceValidationResult, request *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	if subject == nil {
		return nil, nil
	}
	return tokenclaims.ForAccessToken(subject.Claims(), resources), nil
}

type PersistedGrantService struct {
	store storage.PersistedGrantStore
}

func NewPersistedGrantService(store storage.PersistedGrantStore) *PersistedGrantService {
	return &PersistedGrantService{store: store}
}

func (s *PersistedGrantService) RemoveAllGrantsAsync(ctx context.Context, subjectId, clientId, sessionId string) error {
	err := s.store.RemoveAll(ctx, &storage.PersistedGrantFilter{SubjectId: subjectId, ClientId: clientId, SessionId: sessionId})
	return storeerr.Wrap("remove persisted grants", err)
}

type HandleGenerationService struct{}

func NewHandleGenerationService() HandleGenerationService { return HandleGenerationService{} }
func (HandleGenerationService) Generate() (string, error) { return utils.CreateUniqueId(32, utils.Hex) }
