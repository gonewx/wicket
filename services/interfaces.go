// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package services

import (
	"context"
	"errors"
	"time"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
	core_models "github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// SystemClock returns the current time.
// input: none -> behavior: read clock -> output: current time.
type SystemClock interface {
	Now() time.Time
}

// DistributedCache stores small opaque byte values by key.
// input: key/value/options -> behavior: set/get/remove cache item -> output: value or error.
type DistributedCache interface {
	Get(string) ([]byte, error)
	Set(string, []byte, *DistributedCacheEntryOptions) error
	Remove(string) error
}

type DistributedCacheEntryOptions struct {
	AbsoluteExpiration time.Time
}

// ServerUrls derives request-relative server URLs.
// input: current request -> behavior: derive origin/base/relative URL -> output: URL string.
type ServerUrls interface {
	Origin() string
	BasePath() string
	BaseUrl() string
	GetWicketRelativeUrl(string) string
}

// IssuerNameService returns the current issuer name.
// input: current request/options -> behavior: derive issuer -> output: issuer string.
type IssuerNameService interface {
	GetCurrent() string
}

// JwtRequestUriHttpClient retrieves JWT request objects.
// input: URL -> behavior: fetch body -> output: body or error.
type JwtRequestUriHttpClient interface {
	GetJwt(string, *models.Client) (string, error)
}

// CorsPolicyService decides whether an origin is allowed.
// input: origin -> behavior: evaluate client origins -> output: allowed flag.
type CorsPolicyService interface {
	IsOriginAllowed(string) bool
}

// UserSession tracks the current user session.
// input: principal/properties/client id -> behavior: create/read session state -> output: session data or error.
type UserSession interface {
	// EnsureSessionIdCookie recovers the session the request's session cookie
	// names, as the other methods do on their own when they need it, and
	// returns the failure of the session store that kept it from doing so. A
	// host calls it to trigger the recovery early or to learn about that
	// failure. The cookie of a request without an authenticated user is kept.
	// When the authenticated user is not the user of the session, the cookie
	// is cleared, and the grants issued within the session are revoked if the
	// host declared that they are once another user signs in on it.
	EnsureSessionIdCookie(ctx context.Context) error
	RemoveSessionIdCookie() error
	CreateSessionId(ctx context.Context, principal *claims.ClaimsPrincipal, properties *auth.Properties) (string, error)
	GetSessionId() string
	GetClientList() ([]string, error)
	GetUser() *claims.ClaimsPrincipal
	AddClientId(ctx context.Context, clientId string) error
	Item(string) (any, bool)
	SetItem(string, any)
}

// ProfileService supplies profile claims and active-state checks.
// input: profile/is-active context -> behavior: mutate context -> output: context fields or error.
//
// When the call comes from the userinfo endpoint or the validation of an
// access token, the subject of the context is built from the claims of that
// token. It holds sub and the authentication claims the token carries;
// anything else is there only when a granted API registers it. Look the user
// up by sub and hand the claims to ProfileDataRequestContext.AddRequestedClaims
// rather than reading them from the subject.
//
// Neither method returns an error or receives a context. IsActiveContext
// arrives with IsActive set to true, so an IsActive that changes nothing lets
// the user through. When the lookup of the user fails, for example because the
// database is down, set IsActive to false and log the cause; otherwise disabled
// users can sign in and refresh tokens for as long as the failure lasts. Every
// user then counts as disabled: the token endpoint answers invalid_grant,
// userinfo invalid_token, and introspection active=false, so users may have to
// sign in again. Retry a brief failure first, and give the lookup a timeout of
// its own.
type ProfileService interface {
	GetProfileData(*contexts.ProfileDataRequestContext)
	IsActive(*contexts.IsActiveContext)
}

// ClaimsService creates token claims from current request context.
// input: subject/resources/request -> behavior: select claims -> output: claims or error.
//
// It decides neither the claims only the server writes (iss, aud, exp, iat,
// nbf, jti, client_id, scope, cnf, nonce, at_hash, c_hash, s_hash, azp,
// reference_token_id) nor sid: the token service drops them from the result
// and sets its own. An error refuses issuing the token.
//
// When a refresh token is redeemed by a client that does not set
// UpdateAccessTokenClaimsOnRefresh, GetAccessTokenClaims is asked again. The
// subject is then authenticated but holds only the claims saved with the
// access token, without sid and the claims only the server writes: a claim of
// the user that was not released at issuance is missing, so a claim derived
// from it cannot be derived again. A saved claim that is not returned with the
// same value, compared as JSON, is left out of the new token, and one that was
// not saved is not added. Set UpdateAccessTokenClaimsOnRefresh on the client
// when the claims service needs the whole subject.
type ClaimsService interface {
	GetIdentityTokenClaims(*claims.ClaimsPrincipal, *validators_models.ResourceValidationResult, bool, *validators_models.ValidatedRequest) ([]*claims.Claim, error)
	GetAccessTokenClaims(*claims.ClaimsPrincipal, *validators_models.ResourceValidationResult, *validators_models.ValidatedRequest) ([]*claims.Claim, error)
}

// KeyMaterialService exposes signing and validation key material.
// input: allowed algorithms -> behavior: choose configured key material -> output: credentials/keys or error.
type KeyMaterialService interface {
	GetSigningCredentials(ctx context.Context, allowed []string) (*tokens.SigningCredentials, error)
	GetAllSigningCredentials(ctx context.Context) ([]*tokens.SigningCredentials, error)
	GetValidationKeys(ctx context.Context) ([]*core_models.SecurityKeyInfo, error)
}

// TokenCreationService serializes a token.
// input: token model -> behavior: create serialized security token -> output: token string or error.
type TokenCreationService interface {
	CreateToken(ctx context.Context, token *models.Token) (string, error)
}

// TokenService creates protocol token models and serializes them.
// input: token creation request/model -> behavior: create or serialize token -> output: token model/string or error.
type TokenService interface {
	CreateAccessToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*models.Token, error)
	CreateIdentityToken(ctx context.Context, request *responses_models.TokenCreationRequest) (*models.Token, error)
	CreateSecurityToken(ctx context.Context, token *models.Token) (string, error)
}

// RefreshTokenService manages refresh token handles.
// input: refresh token request/handle -> behavior: create, validate, or update -> output: handle/result or error.
type RefreshTokenService interface {
	CreateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenCreationRequest) (string, error)
	// UpdateRefreshToken records a redemption of the refresh token in
	// request and returns the handle the client is to use next. When the
	// token can no longer be redeemed, because it has been redeemed for a
	// new handle or was revoked or removed since validation, it returns an
	// error wrapping storage.ErrVersionConflict; the token endpoint answers
	// that error with invalid_grant. A concurrent redemption that keeps the
	// handle is no such reason. Custom implementations must honor this
	// contract so such redemptions are refused rather than answered with a
	// server error.
	UpdateRefreshToken(ctx context.Context, request *responses_models.RefreshTokenUpdateRequest) (string, error)
	ValidateRefreshToken(ctx context.Context, handle string, client *models.Client) *validators_models.TokenValidationResult
}

// ErrInvalidRevocationScope reports a call of
// PersistedGrantService.RemoveAllGrantsAsync whose arguments do not name a
// scope it revokes. Nothing was removed, and repeating the call does not help.
var ErrInvalidRevocationScope = errors.New("revocation scope is invalid: a subject id is required and a session id is not supported")

// PersistedGrantService revokes what a user granted.
// input: subject, optional client -> behavior: remove the grants -> output: error.
type PersistedGrantService interface {
	// RemoveAllGrantsAsync removes the grants of a user: remembered consents,
	// unredeemed authorization codes, approved device codes, backchannel
	// authentication (CIBA) requests including those not approved yet, refresh
	// tokens, reference access tokens and persisted grants. With an empty
	// clientId it removes them for every client, otherwise for that client
	// only. The identifiers are compared exactly as given; the user of a CIBA
	// request is the one its Subject names, not its login hint.
	//
	// An empty subjectId or a non-empty sessionId fails with
	// ErrInvalidRevocationScope and removes nothing.
	//
	// A nil error means that every such record stored before the call started
	// is gone. Any other error means that some may be left: the stores are
	// asked independently of one another, nothing is rolled back, and calling
	// again with the same arguments removes the rest.
	//
	// Once started, the removals run to their end: neither the cancellation
	// nor the deadline of ctx stops them.
	//
	// The revocation does not reach JWT access tokens already issued, which
	// stay valid until they expire; the user's sign-in and server-side
	// sessions, which the host ends itself; a consent answer the user has
	// submitted and no authorization request has used yet; and records that
	// requests in progress write while or after it runs.
	RemoveAllGrantsAsync(ctx context.Context, subjectId, clientId, sessionId string) error
}

// HandleGenerationService creates opaque handles.
// input: none -> behavior: generate random handle -> output: handle string or error.
type HandleGenerationService interface {
	Generate() (string, error)
}

// UserCodeGenerator creates device-flow user codes.
// input: none -> behavior: generate code and expose policy -> output: code/type/retry limit.
// Generate must draw from a cryptographically secure random source (such
// as crypto/rand), and the code space must carry enough entropy that the
// code cannot practically be guessed within its lifetime (RFC 8628 §5.1,
// §6.1). The default generator draws 9-digit numeric codes from crypto/rand.
type UserCodeGenerator interface {
	Generate() string
	GetUserCodeType() string
	GetRetryLimit() int
}

// UserCodeService chooses a user-code generator by type.
// input: code type -> behavior: select generator -> output: generator.
type UserCodeService interface {
	GetGenerator(string) UserCodeGenerator
}

// DeviceFlowCodeService stores and retrieves device-flow codes.
// input: user/device code -> behavior: store/find/update/take device authorization -> output: data or error.
type DeviceFlowCodeService interface {
	// StoreDeviceAuthorization stores the record with version 1, written back
	// to the caller's data.Version; see storage.DeviceFlowStore.
	StoreDeviceAuthorization(ctx context.Context, userCode string, data *models.DeviceCode) (string, error)
	FindByUserCode(ctx context.Context, userCode string) (*models.DeviceCode, error)
	FindByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error)
	// UpdateByUserCode replaces the record under userCode when its stored
	// version equals expectedVersion; see storage.DeviceFlowStore.
	UpdateByUserCode(ctx context.Context, userCode string, data *models.DeviceCode, expectedVersion int) error
	// TakeByDeviceCode atomically removes and returns the record under
	// deviceCode; see storage.DeviceFlowStore.
	TakeByDeviceCode(ctx context.Context, deviceCode string) (*models.DeviceCode, error)
	RemoveByDeviceCode(ctx context.Context, deviceCode string) error
}

// ConsentService evaluates and stores user consent for an authorization request.
// input: subject/client/scopes or authorization request/consent -> behavior: decide
// whether consent is required, persist a remembered decision, or grant/deny consent
// -> output: decision flag or error.
type ConsentService interface {
	RequiresConsent(context.Context, *claims.ClaimsPrincipal, *models.Client, []*validators_models.ParsedScopeValue) (bool, error)
	UpdateConsent(context.Context, *claims.ClaimsPrincipal, *models.Client, []*validators_models.ParsedScopeValue) error
	GrantConsent(*messages.AuthorizationRequest, *messages.ConsentResponse, string) error
	DenyAuthorization(*messages.AuthorizationRequest, string) error
}

// InteractionService reads and updates user-interaction state.
// input: return URL/request/consent -> behavior: retrieve context or persist decision -> output: context or error.
type InteractionService interface {
	GetAuthorizationContext(ctx context.Context, returnUrl string) (*messages.AuthorizationRequest, error)
	GetLogoutContext(ctx context.Context, logoutId string) (*messages.LogoutRequest, error)
	GetErrorContext(ctx context.Context, errorId string) (*messages.ErrorMessage, error)
	GrantConsent(ctx context.Context, request *messages.AuthorizationRequest, consent *messages.ConsentResponse, subject string) error
	DenyAuthorization(ctx context.Context, request *messages.AuthorizationRequest, subject string) error
}

// BackchannelLogoutService sends back-channel logout notifications.
// input: logout context -> behavior: dispatch notifications -> output: error.
type BackchannelLogoutService interface {
	SendLogoutNotificationsAsync(*contexts.LogoutNotificationContext) error
}

// DeviceFlowThrottlingService enforces device-flow polling interval.
// input: device code/details -> behavior: check throttling state -> output: slow-down flag or error.
type DeviceFlowThrottlingService interface {
	ShouldSlowDown(ctx context.Context, deviceCode string, details *models.DeviceCode) (bool, error)
}

// BackchannelAuthenticationNotificationService sends CIBA ping notifications.
// BackchannelAuthenticationDecisionService calls it after it has stored a
// decision, once and without retrying.
//
// The default Notify sends nothing and returns nil for a nil request and for
// one whose DeliveryMode is not ping. It returns an error without sending
// anything when the record holds no valid notification token or no https
// notification endpoint, and it gives up after five seconds, or earlier when
// ctx ends or the HTTP client has a shorter timeout. The text of its error
// carries neither the request id nor the token nor more of the endpoint than
// host and port; errors.Is and errors.As still reach the cause.
//
// Notify does not look at the status of the request. A host that calls it
// itself, because it wrote the decision to the store directly, or because the
// outcome of Approve or Deny was unclear, reads the record first and sends only
// for a decided request that has not expired:
//
//	request, err := requests.FindBackchannelAuthenticationRequest(ctx, requestID)
//	if err != nil {
//		return err
//	}
//	if !request.ExpirationTime.IsZero() && request.ExpirationTime.Before(time.Now()) {
//		return nil // expired: the client knows from expires_in
//	}
//	switch request.Status {
//	case models.BackchannelAuthenticationRequestStatusApproved,
//		models.BackchannelAuthenticationRequestStatusDenied:
//		return notifications.Notify(ctx, request)
//	}
//	return nil // still pending, or already redeemed
type BackchannelAuthenticationNotificationService interface {
	Notify(ctx context.Context, request *models.BackchannelAuthenticationRequest) error
}

// BackchannelAuthenticationThrottlingService enforces per-request CIBA poll interval.
// input: request id/details -> behavior: update poll timing when needed -> output: slow-down flag or error.
type BackchannelAuthenticationThrottlingService interface {
	ShouldSlowDown(string, *models.BackchannelAuthenticationRequest) (bool, error)
}

type SessionValidationType string

const SessionValidationTypeAccessToken SessionValidationType = "access_token"

type SessionValidationRequest struct {
	Type      SessionValidationType
	Token     string
	Client    *models.Client
	ClientId  string
	SubjectId string
	SessionId string
}

// SessionCoordinationService validates whether a referenced session is still
// valid during token use. input: session validation request -> behavior:
// pass-through when server-side sessions are disabled, real store-backed
// validation when enabled -> output: validity flag or error.
type SessionCoordinationService interface {
	ValidateSession(ctx context.Context, request *SessionValidationRequest) (bool, error)
}
