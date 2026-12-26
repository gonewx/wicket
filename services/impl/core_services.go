// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gonewx/wicket/accessor"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/tokenclaims"
	"github.com/gonewx/wicket/models/contexts"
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

type HandleGenerationService struct{}

func NewHandleGenerationService() HandleGenerationService { return HandleGenerationService{} }
func (HandleGenerationService) Generate() (string, error) { return utils.CreateUniqueId(32, utils.Hex) }
