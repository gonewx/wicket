// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/storeerr"
	"github.com/gonewx/wicket/internal/tokenclaims"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/utils"
)

type TokenService struct {
	claims        services.ClaimsService
	reference     storage.ReferenceTokenStore
	tokenCreation services.TokenCreationService
	clock         services.SystemClock
	keys          services.KeyMaterialService
	options       *config_options.WicketOptions
	logger        *slog.Logger
	request       *http.Request
	confirmation  services.AccessTokenConfirmation
	handles       services.HandleGenerationService
	// unscopedClaims puts every claim of the subject into the tokens, see
	// SetUnscopedClaims.
	unscopedClaims bool
}

// NewTokenService builds the token service. claims selects the claims of the
// subject a token carries; nil selects them as NewClaimsService does.
// confirmation decides the confirmation of every access token serialized; nil
// leaves the confirmation a token model carries untouched.
func NewTokenService(
	claims services.ClaimsService,
	reference storage.ReferenceTokenStore,
	tokenCreation services.TokenCreationService,
	clock services.SystemClock,
	keys services.KeyMaterialService,
	options *config_options.WicketOptions,
	logger *slog.Logger,
	request *http.Request,
	confirmation services.AccessTokenConfirmation,
) *TokenService {
	return &TokenService{claims: claims, reference: reference, tokenCreation: tokenCreation, clock: clock, keys: keys, options: options, logger: logger, request: request, confirmation: confirmation, handles: NewHandleGenerationService()}
}

// SetHandleGenerationService installs the generator reference token handles
// are drawn from. nil restores the default generator.
func (s *TokenService) SetHandleGenerationService(handles services.HandleGenerationService) {
	if handles == nil {
		handles = NewHandleGenerationService()
	}
	s.handles = handles
}

// SetUnscopedClaims declares whether tokens carry every claim of the subject
// instead of those the claims service selects for the granted resources. Off
// by default.
func (s *TokenService) SetUnscopedClaims(unscoped bool) {
	s.unscopedClaims = unscoped
}

// accessTokenClaims returns the claims of the subject of request its access
// token carries. The claims the server writes are not among them, and sid
// only when the request belongs to no session.
func (s *TokenService) accessTokenClaims(request *responses_models.TokenCreationRequest) ([]*claims.Claim, error) {
	if request.Subject == nil {
		return nil, nil
	}
	if s.unscopedClaims {
		return tokenclaims.WithoutNil(request.Subject.Claims()), nil
	}
	selected, err := s.claimsService().GetAccessTokenClaims(request.Subject, request.ValidatedResources, request.ValidatedRequest)
	if err != nil {
		return nil, fmt.Errorf("create access token: select claims: %w", err)
	}
	return subjectTokenClaims(selected, request), nil
}

// identityTokenClaims is accessTokenClaims for the identity token.
func (s *TokenService) identityTokenClaims(request *responses_models.TokenCreationRequest) ([]*claims.Claim, error) {
	if request.Subject == nil {
		return nil, nil
	}
	if s.unscopedClaims {
		return tokenclaims.WithoutNil(request.Subject.Claims()), nil
	}
	selected, err := s.claimsService().GetIdentityTokenClaims(request.Subject, request.ValidatedResources, request.IncludeAllIdentityClaims, request.ValidatedRequest)
	if err != nil {
		return nil, fmt.Errorf("create identity token: select claims: %w", err)
	}
	return subjectTokenClaims(selected, request), nil
}

// subjectTokenClaims takes what only the server decides out of the claims a
// claims service selected, and keeps the session id of the subject when the
// request belongs to no session.
func subjectTokenClaims(selected []*claims.Claim, request *responses_models.TokenCreationRequest) []*claims.Claim {
	selected = tokenclaims.WithoutServerClaims(selected)
	if request.ValidatedRequest.SessionId != "" {
		return selected
	}
	return tokenclaims.WithSessionId(selected, request.Subject.Claims())
}

// claimsService returns the injected claims service, or the default one.
func (s *TokenService) claimsService() services.ClaimsService {
	if s.claims == nil {
		return NewClaimsService()
	}
	return s.claims
}

// FilterSavedTokenClaims implements services.SavedTokenClaimsFilter. The
// claims service is asked again with the saved claims as the subject, so a
// claim it no longer releases is left out; what it returns beyond the saved
// claims is not added.
func (s *TokenService) FilterSavedTokenClaims(ctx context.Context, saved []*claims.Claim, request *responses_models.TokenCreationRequest) ([]*claims.Claim, error) {
	if s.unscopedClaims {
		return tokenclaims.WithoutNil(saved), nil
	}
	if request == nil {
		return nil, errors.New("filter saved token claims: request is required")
	}
	// The claims service receives copies, down to nested maps and slices: the
	// refresh token store may share the saved claims.
	subject := claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType(wicket.WicketAuthenticationType),
		claims.WithClaims(tokenclaims.Copies(tokenclaims.WithoutServerClaims(saved))),
	)))
	released, err := s.claimsService().GetAccessTokenClaims(subject, request.ValidatedResources, request.ValidatedRequest)
	if err != nil {
		return nil, fmt.Errorf("filter saved token claims: select claims: %w", err)
	}
	return tokenclaims.Reissuable(saved, released), nil
}

// CreateAccessToken assembles an access token for request. It requires a
// non-nil request and ValidatedRequest; ValidatedRequest.Client is optional,
// and when present its IncludeJwtId is copied onto the token.
func (s *TokenService) CreateAccessToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	if request == nil {
		return nil, errors.New("create access token: request is required")
	}
	if request.ValidatedRequest == nil {
		return nil, errors.New("create access token: validated request is required")
	}
	tokenClaims, err := s.accessTokenClaims(request)
	if err != nil {
		return nil, err
	}
	audiences := []string(nil)
	if request.ValidatedResources != nil && request.ValidatedResources.Resources != nil {
		for _, resource := range request.ValidatedResources.Resources.ApiResources() {
			if resource != nil && resource.Resource != nil && resource.Name != "" && !utils.Contains(audiences, resource.Name) {
				audiences = append(audiences, resource.Name)
			}
		}
		sort.Strings(audiences)
	}
	// A session-bound access token carries the session id so downstream
	// validation can coordinate server-side session lifetime. Any session id
	// carried in from the subject's claims is dropped first so the token never
	// ends up with more than one, which would serialize as a JSON array.
	if request.ValidatedRequest.SessionId != "" {
		tokenClaims = append(
			utils.Where(tokenClaims, func(c *claims.Claim) bool { return c.Type != wicket.JwtClaimTypesSessionId }),
			claims.NewClaim(
				claims.WithClaimType(wicket.JwtClaimTypesSessionId),
				claims.WithClaimValue(request.ValidatedRequest.SessionId),
			),
		)
	}
	// The token itself names the requesting client and the granted scopes
	// (RFC 9068 §2.2); any same-typed claims carried in from the subject are
	// dropped first so each stays single-valued per grant.
	if request.ValidatedRequest.ClientId != "" {
		tokenClaims = append(
			utils.Where(tokenClaims, func(c *claims.Claim) bool { return c.Type != wicket.JwtClaimTypesClientId }),
			claims.NewClaim(
				claims.WithClaimType(wicket.JwtClaimTypesClientId),
				claims.WithClaimValue(request.ValidatedRequest.ClientId),
			),
		)
	}
	if request.ValidatedResources != nil {
		tokenClaims = utils.Where(tokenClaims, func(c *claims.Claim) bool { return c.Type != wicket.JwtClaimTypesScope })
		for _, scope := range request.ValidatedResources.RawScopeValues() {
			tokenClaims = append(tokenClaims, claims.NewClaim(
				claims.WithClaimType(wicket.JwtClaimTypesScope),
				claims.WithClaimValue(scope),
			))
		}
	}
	token := &storage_models.Token{CreationTime: s.clock.Now(), Type: wicket.TokenTypesAccessToken, Claims: tokenClaims, Audiences: audiences}
	token.Issuer = request.ValidatedRequest.IssuerName
	token.Lifetime = request.ValidatedRequest.AccessTokenLifetime
	// The token names its client and the form that client is configured
	// to receive, so the serialization step can tell a self-contained
	// token from one kept server side.
	token.ClientId = request.ValidatedRequest.ClientId
	token.AccessTokenType = request.ValidatedRequest.AccessTokenType
	// The client decides whether its access tokens carry a jwt id; the id
	// itself is generated when the token is serialized.
	if request.ValidatedRequest.Client != nil {
		token.IncludeJwtId = request.ValidatedRequest.Client.IncludeJwtId
	}
	return token, nil
}

// CreateIdentityToken assembles an identity token for request. It requires a
// non-nil request, ValidatedRequest and ValidatedRequest.Client.
func (s *TokenService) CreateIdentityToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*storage_models.Token, error) {
	if request == nil {
		return nil, errors.New("create identity token: request is required")
	}
	if request.ValidatedRequest == nil {
		return nil, errors.New("create identity token: validated request is required")
	}
	if request.ValidatedRequest.Client == nil {
		return nil, errors.New("create identity token: client is required")
	}
	tokenClaims, err := s.identityTokenClaims(request)
	if err != nil {
		return nil, err
	}
	appendClaim := func(claimType string, value string) {
		if value == "" {
			return
		}
		tokenClaims = append(
			utils.Where(tokenClaims, func(c *claims.Claim) bool { return c.Type != claimType }),
			claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value)),
		)
	}
	appendClaim(wicket.JwtClaimTypesNonce, request.Nonce)
	appendClaim(wicket.JwtClaimTypesStateHash, request.StateHash)
	// An identity token issued within a user session names that session
	// (OIDC Front-Channel and Back-Channel Logout: sid), so a relying party can
	// match a later logout notification to it. Anonymous requests carry none.
	appendClaim(wicket.JwtClaimTypesSessionId, request.ValidatedRequest.SessionId)
	if request.AccessTokenToHash != "" || request.AuthorizationCodeToHash != "" {
		algorithm, err := s.identitySigningAlgorithm(ctx, request)
		if err != nil {
			return nil, err
		}
		if request.AccessTokenToHash != "" {
			hash, err := utils.CreateHashClaimValue(request.AccessTokenToHash, algorithm)
			if err != nil {
				return nil, fmt.Errorf("create identity token: hash access token: %w", err)
			}
			appendClaim(wicket.JwtClaimTypesAccessTokenHash, hash)
		}
		if request.AuthorizationCodeToHash != "" {
			hash, err := utils.CreateHashClaimValue(request.AuthorizationCodeToHash, algorithm)
			if err != nil {
				return nil, fmt.Errorf("create identity token: hash authorization code: %w", err)
			}
			appendClaim(wicket.JwtClaimTypesAuthorizationCodeHash, hash)
		}
	}
	token := &storage_models.Token{CreationTime: s.clock.Now(), Type: wicket.TokenTypesIdentityToken, Claims: tokenClaims}
	token.Issuer = request.ValidatedRequest.IssuerName
	// An identity token is addressed to the requesting client (OIDC Core
	// §2: aud MUST contain the relying party's client_id).
	if request.ValidatedRequest.ClientId != "" {
		token.Audiences = []string{request.ValidatedRequest.ClientId}
	}
	token.Lifetime = request.ValidatedRequest.Client.IdentityTokenLifetime
	return token, nil
}

// identitySigningAlgorithm resolves the algorithm the identity token will be
// signed with, which fixes the hash size of the derived at_hash/c_hash claims.
func (s *TokenService) identitySigningAlgorithm(ctx context.Context, request *responses_models.TokenCreationRequest) (string, error) {
	var allowed []string
	if request.ValidatedRequest != nil && request.ValidatedRequest.Client != nil {
		allowed = request.ValidatedRequest.Client.AllowedIdentityTokenSigningAlgorithms
	}
	credential, err := s.keys.GetSigningCredentials(ctx, allowed)
	if err != nil {
		return "", fmt.Errorf("create identity token: resolve signing credential: %w", err)
	}
	if credential == nil {
		return "", errors.New("create identity token: no signing credential available")
	}
	return credential.Algorithm, nil
}

func (s *TokenService) CreateSecurityToken(ctx context.Context, token *storage_models.Token) (string, error) {
	// Every access token is bound here, the one exit all of them share,
	// including the access token a refresh request reissues unchanged: the
	// binding always follows the certificate and the DPoP proof of the
	// current request.
	if token.Type == wicket.TokenTypesAccessToken && s.confirmation != nil {
		confirmation, err := s.confirmation.Confirmation(ctx, s.request, token.ClientId)
		if err != nil {
			return "", err
		}
		token.Confirmation = confirmation
	}
	// Only access tokens carry a jwt id, and only when the client opted in. Any
	// value carried in from an earlier assembly is dropped and replaced with a
	// freshly generated one so the id is never reused.
	if token.Type == wicket.TokenTypesAccessToken && token.IncludeJwtId {
		jwtId, err := utils.CreateUniqueId(16, utils.Base64Url)
		if err != nil {
			return "", fmt.Errorf("create security token: generate jwt id: %w", err)
		}
		token.Claims = append(
			utils.Where(token.Claims, func(c *claims.Claim) bool { return c.Type != wicket.JwtClaimTypesJwtId }),
			claims.NewClaim(
				claims.WithClaimType(wicket.JwtClaimTypesJwtId),
				claims.WithClaimValue(jwtId),
			),
		)
	}
	// Only an access token is ever handed out by reference; every other token
	// kind is a signed JWT whatever its access token type says.
	if token.Type == wicket.TokenTypesAccessToken && token.AccessTokenType == wicket.AccessTokenTypeReference {
		return s.createReferenceToken(ctx, token)
	}
	return s.tokenCreation.CreateToken(ctx, token)
}

// Fixed texts of the errors the reference token path reports. A handle is a
// credential and a store may echo the key it was given in its own error, so
// none of these texts varies with what a store returned.
const (
	referenceTokenMissingClientMessage   = "create security token: reference token names no client"
	referenceTokenMissingStoreMessage    = "create security token: reference token store is not available"
	referenceTokenDuplicateHandleMessage = "create security token: reference token handle already exists"
	referenceTokenStoreFailureMessage    = "create security token: reference token store write failed"
)

// createReferenceToken keeps the token server side under a freshly generated
// opaque handle and returns that handle. It fails closed: no handle is
// returned unless the store accepted the record, and no signed token is
// issued in its place.
func (s *TokenService) createReferenceToken(ctx context.Context, token *storage_models.Token) (string, error) {
	// Validation finds the owning client through this field; a record
	// without it could never be used.
	if token.ClientId == "" {
		return "", errors.New(referenceTokenMissingClientMessage)
	}
	if s.reference == nil {
		return "", errors.New(referenceTokenMissingStoreMessage)
	}
	// A token service built as a literal carries no generator.
	var handles services.HandleGenerationService = NewHandleGenerationService()
	if s.handles != nil {
		handles = s.handles
	}
	handle, err := handles.Generate()
	if err != nil {
		return "", fmt.Errorf("create security token: generate reference token handle: %w", err)
	}
	if handle == "" {
		return "", errors.New("create security token: generate reference token handle: empty handle")
	}
	// The store receives its own copy: the caller keeps using its model after
	// this call, and a store is free to retain what it is given.
	stored := *token
	stored.Claims = append([]*claims.Claim(nil), token.Claims...)
	stored.Audiences = append([]string(nil), token.Audiences...)
	stored.AllowedSigningAlgorithms = append([]string(nil), token.AllowedSigningAlgorithms...)
	// Validation turns only the record's claims into token claims, so the
	// confirmation is also kept as a cnf claim of the stored copy.
	if strings.TrimSpace(token.Confirmation) != "" {
		var confirmation map[string]any
		if err := json.Unmarshal([]byte(token.Confirmation), &confirmation); err != nil || confirmation == nil {
			return "", errors.New("create security token: reference token confirmation is not a JSON object")
		}
		stored.Claims = append(
			utils.Where(stored.Claims, func(c *claims.Claim) bool { return c.Type != wicket.JwtClaimTypesConfirmation }),
			claims.NewClaim(
				claims.WithClaimType(wicket.JwtClaimTypesConfirmation),
				claims.WithClaimValue(confirmation),
			),
		)
	}
	if err := s.reference.StoreReferenceToken(ctx, handle, &stored); err != nil {
		duplicate := errors.Is(err, storage.ErrDuplicateHandle)
		category := "store_failure"
		if duplicate {
			category = "duplicate_handle"
		}
		if s.logger != nil {
			// Neither the handle nor the store's error text is logged; the
			// store reports the detailed cause on its own side.
			s.logger.Error("Reference token could not be stored",
				slog.String("clientId", token.ClientId),
				slog.String("category", category),
				storeerr.Attr(err),
			)
		}
		// The text is fixed, while the store's own error stays reachable
		// through errors.Is and errors.As.
		if duplicate {
			return "", storeerr.Fixed(referenceTokenDuplicateHandleMessage, err)
		}
		return "", storeerr.Fixed(referenceTokenStoreFailureMessage, err)
	}
	return handle, nil
}
