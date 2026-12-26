// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package wechatverify verifies a WeChat mobile-app login credential by
// exchanging it server-side for a stable user identifier.
//
// The package is a back-end capability only: it owns no HTTP handler, no
// cookie, and no redirect. A business back end hands it the authorization code
// its app obtained from the WeChat SDK and receives a verified identity in
// return, so the application secret never has to be distributed to every
// consuming system.
package wechatverify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/gonewx/wicket/internal/backchannel"
)

// DefaultEndpoint is the mobile-app credential exchange endpoint. It is not
// the mini-program session endpoint; the two are different products with
// different response shapes.
const DefaultEndpoint = "https://api.weixin.qq.com/sns/oauth2/access_token"

// DefaultRefreshEndpoint is the endpoint an access token is renewed at with
// the refresh token the exchange returned.
const DefaultRefreshEndpoint = "https://api.weixin.qq.com/sns/oauth2/refresh_token"

// DefaultUserInfoEndpoint is the endpoint a user's profile is read from with
// an access token.
const DefaultUserInfoEndpoint = "https://api.weixin.qq.com/sns/userinfo"

// minAppSecretLength is the shortest application secret NewVerifier accepts.
// Real secrets are far longer; the floor exists so that redacting the secret
// out of error text cannot become a side channel that reveals it.
const minAppSecretLength = 16

// defaultTimeout bounds a single exchange when the caller supplies no client
// of its own.
const defaultTimeout = 10 * time.Second

// Verifier exchanges an authorization code for a verified identity.
type Verifier interface {
	Verify(ctx context.Context, code string) (*VerifiedIdentity, error)
}

// Client is a Verifier that can also renew an access token and read the
// user's profile. It is a separate interface rather than an extension of
// Verifier, because adding methods to Verifier would break every
// implementation and test double callers wrote against it.
//
// NewVerifier and NewClient return the same concrete type, so a Verifier
// obtained from NewVerifier also satisfies Client.
type Client interface {
	Verifier

	// Refresh renews an access token with a refresh token obtained from
	// Verify or from an earlier Refresh.
	Refresh(ctx context.Context, refreshToken string) (*RefreshedToken, error)

	// UserInfo reads the profile of the user identified by openid, with an
	// access token issued for that user.
	UserInfo(ctx context.Context, accessToken, openid string) (*UserProfile, error)
}

// SubjectSource records which identifier Subject was taken from.
type SubjectSource string

const (
	// SubjectFromUnionID means Subject holds the cross-application
	// identifier, stable across every application under the same open
	// platform account.
	SubjectFromUnionID SubjectSource = "unionid"

	// SubjectFromOpenID means the cross-application identifier was absent
	// and Subject fell back to the per-application identifier. This is a
	// degraded identity: it is stable only within this one application.
	SubjectFromOpenID SubjectSource = "openid"
)

// VerifiedIdentity is the outcome of a successful exchange.
type VerifiedIdentity struct {
	// Subject is the identifier a consumer should key its user record on:
	// UnionID when present, OpenID otherwise.
	Subject string

	// SubjectSource states which of the two Subject came from, so a
	// consumer can detect and act on the degraded case.
	SubjectSource SubjectSource

	// UnionID is the raw cross-application identifier. It is returned only
	// when the application has user-info authorization and the account is
	// bound to an open platform account, so an empty value is a normal
	// outcome rather than an error.
	UnionID string

	// OpenID is the raw per-application identifier. Non-empty on success.
	OpenID string

	// Scope is the granted authorization scope, passed through verbatim.
	Scope string

	// AccessToken is the access token the exchange issued. It is what
	// UserInfo is called with. It is empty when the provider did not return
	// one; Verify does not refuse on that. The package does not store it;
	// the caller keeps it for as long as it needs it.
	AccessToken string

	// RefreshToken renews AccessToken through Refresh once it expires.
	RefreshToken string

	// ExpiresAt is when AccessToken expires: the moment the response
	// arrived plus the lifetime the provider stated. It is the zero time
	// when the provider stated no usable lifetime.
	ExpiresAt time.Time
}

// String renders the identity with its tokens redacted. The fmt verbs, slog
// and the structured renderings below never show a token; encoding/json does,
// deliberately, because it is the channel a caller stores the tokens through.
func (i VerifiedIdentity) String() string {
	return fmt.Sprintf("wechatverify.VerifiedIdentity{Subject:%s, SubjectSource:%s, UnionID:%s, "+
		"OpenID:%s, Scope:%s, AccessToken:%s, RefreshToken:%s, ExpiresAt:%s}",
		i.Subject, i.SubjectSource, i.UnionID, i.OpenID, i.Scope,
		secretDisplay(i.AccessToken), secretDisplay(i.RefreshToken), i.ExpiresAt.Round(0))
}

// GoString renders the identity for %#v with its tokens redacted.
func (i VerifiedIdentity) GoString() string {
	return fmt.Sprintf("wechatverify.VerifiedIdentity{Subject:%q, SubjectSource:%q, UnionID:%q, "+
		"OpenID:%q, Scope:%q, AccessToken:%q, RefreshToken:%q, ExpiresAt:%#v}",
		i.Subject, string(i.SubjectSource), i.UnionID, i.OpenID, i.Scope,
		secretDisplay(i.AccessToken), secretDisplay(i.RefreshToken), i.ExpiresAt)
}

// Format implements fmt.Formatter so that no verb falls back to printing the
// raw fields: %#v renders GoString and every other verb formats String.
func (i VerifiedIdentity) Format(f fmt.State, verb rune) {
	formatRedacted(f, verb, i.String(), i.GoString())
}

// LogValue renders the identity for slog with its tokens redacted.
func (i VerifiedIdentity) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("Subject", i.Subject),
		slog.String("SubjectSource", string(i.SubjectSource)),
		slog.String("UnionID", i.UnionID),
		slog.String("OpenID", i.OpenID),
		slog.String("Scope", i.Scope),
		slog.String("AccessToken", secretDisplay(i.AccessToken)),
		slog.String("RefreshToken", secretDisplay(i.RefreshToken)),
		slog.Time("ExpiresAt", i.ExpiresAt),
	)
}

// RefreshedToken is the outcome of a successful Refresh.
type RefreshedToken struct {
	// AccessToken is the renewed access token. Non-empty on success.
	AccessToken string

	// RefreshToken is the refresh token to use next time. When it is
	// non-empty the caller replaces the one it holds with it; when the
	// provider returned none it is empty and the caller keeps its old
	// value.
	RefreshToken string

	// ExpiresAt is when AccessToken expires, or the zero time when the
	// provider stated no usable lifetime.
	ExpiresAt time.Time

	// OpenID is the per-application identifier the token belongs to. Refresh
	// does not require it, so it may be empty; call UserInfo with the openid
	// stored from Verify.
	OpenID string

	// Scope is the granted authorization scope, passed through verbatim.
	Scope string
}

// String renders the token with its token values redacted; see
// VerifiedIdentity.String.
func (t RefreshedToken) String() string {
	return fmt.Sprintf("wechatverify.RefreshedToken{AccessToken:%s, RefreshToken:%s, ExpiresAt:%s, "+
		"OpenID:%s, Scope:%s}",
		secretDisplay(t.AccessToken), secretDisplay(t.RefreshToken), t.ExpiresAt.Round(0), t.OpenID, t.Scope)
}

// GoString renders the token for %#v with its token values redacted.
func (t RefreshedToken) GoString() string {
	return fmt.Sprintf("wechatverify.RefreshedToken{AccessToken:%q, RefreshToken:%q, ExpiresAt:%#v, "+
		"OpenID:%q, Scope:%q}",
		secretDisplay(t.AccessToken), secretDisplay(t.RefreshToken), t.ExpiresAt, t.OpenID, t.Scope)
}

// Format implements fmt.Formatter; see VerifiedIdentity.Format.
func (t RefreshedToken) Format(f fmt.State, verb rune) {
	formatRedacted(f, verb, t.String(), t.GoString())
}

// LogValue renders the token for slog with its token values redacted.
func (t RefreshedToken) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("AccessToken", secretDisplay(t.AccessToken)),
		slog.String("RefreshToken", secretDisplay(t.RefreshToken)),
		slog.Time("ExpiresAt", t.ExpiresAt),
		slog.String("OpenID", t.OpenID),
		slog.String("Scope", t.Scope),
	)
}

// formatRedacted writes a value that carries tokens or the secret through only
// its redacted renderings. Without it, a verb String does not govern (%d, for
// one) would make fmt print the struct field by field, tokens or secret
// included.
func formatRedacted(f fmt.State, verb rune, str, goStr string) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, goStr)
		return
	}
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), str)
}

// UserProfile is the outcome of a successful UserInfo call. The fields are
// passed through as the provider returned them.
type UserProfile struct {
	// OpenID is the per-application identifier. It always equals the
	// openid UserInfo was called with.
	OpenID string

	// UnionID is the cross-application identifier, empty when the
	// application is not bound to an open platform account.
	UnionID string

	// Nickname is the user's display name.
	Nickname string

	// Sex is the provider's gender code (by its documentation 1 male,
	// 2 female, 0 unknown). A value the provider sends in a form that is
	// not an integer is read as 0.
	Sex int

	// Province, City and Country are the location the user filled in.
	Province string
	City     string
	Country  string

	// HeadImgURL is the avatar URL; empty when the user has none.
	HeadImgURL string

	// Privilege lists the user's privilege entries.
	Privilege []string
}

// Config configures a Verifier.
type Config struct {
	// AppID is the mobile application identifier. Required.
	AppID string

	// AppSecret is the application secret. Required, and at least
	// minAppSecretLength (16) bytes long. It travels in the request query
	// string, which is why every error path in this package is redacted
	// before it reaches a caller. A very short value would make that
	// redaction shred unrelated error text and, worse, let the pattern of
	// what got replaced hint at the secret, so it is refused outright.
	AppSecret string

	// Endpoint overrides DefaultEndpoint. Empty means DefaultEndpoint.
	Endpoint string

	// RefreshEndpoint overrides DefaultRefreshEndpoint. Empty means
	// DefaultRefreshEndpoint.
	RefreshEndpoint string

	// UserInfoEndpoint overrides DefaultUserInfoEndpoint. Empty means
	// DefaultUserInfoEndpoint.
	UserInfoEndpoint string

	// HTTPClient overrides the internally constructed client. When nil a
	// client bounded by Timeout is built instead. It is copied, not changed;
	// redirects are not followed and its CheckRedirect is not called.
	HTTPClient *http.Client

	// Timeout bounds the internally constructed client. Ignored when
	// HTTPClient is supplied. Zero means defaultTimeout.
	Timeout time.Duration
}

// String renders the configuration with the secret removed, so that printing a
// Config with %v or %+v cannot leak it.
func (c Config) String() string {
	return fmt.Sprintf("wechatverify.Config{AppID:%s, AppSecret:%s, Endpoint:%s, "+
		"RefreshEndpoint:%s, UserInfoEndpoint:%s}",
		c.AppID, secretDisplay(c.AppSecret), c.Endpoint, c.RefreshEndpoint, c.UserInfoEndpoint)
}

// GoString mirrors String for the %#v verb.
func (c Config) GoString() string { return c.String() }

// Format implements fmt.Formatter so that no verb falls back to printing the
// fields. fmt asks no method for %p, for %w, and for a configuration held in an
// unexported field of another struct; these still print the secret.
func (c Config) Format(f fmt.State, verb rune) {
	formatRedacted(f, verb, c.String(), c.GoString())
}

// MarshalJSON renders the configuration with the secret removed. String covers
// only the fmt verbs; a Config reaching a structured encoder — directly, or as
// a field of something larger — would otherwise emit the secret in clear text.
// Decoding is deliberately left untouched, so a configuration can still be read
// from JSON; only the outbound direction is redacted.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AppID            string `json:"AppID"`
		AppSecret        string `json:"AppSecret"`
		Endpoint         string `json:"Endpoint"`
		RefreshEndpoint  string `json:"RefreshEndpoint"`
		UserInfoEndpoint string `json:"UserInfoEndpoint"`
		Timeout          string `json:"Timeout"`
	}{
		AppID:            c.AppID,
		AppSecret:        secretDisplay(c.AppSecret),
		Endpoint:         c.Endpoint,
		RefreshEndpoint:  c.RefreshEndpoint,
		UserInfoEndpoint: c.UserInfoEndpoint,
		Timeout:          c.Timeout.String(),
	})
}

// LogValue renders the configuration with the secret removed. A structured
// logger reaches for this before it reflects over the fields, which is the
// path a consumer takes when it logs its own configuration.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("AppID", c.AppID),
		slog.String("AppSecret", secretDisplay(c.AppSecret)),
		slog.String("Endpoint", c.Endpoint),
		slog.String("RefreshEndpoint", c.RefreshEndpoint),
		slog.String("UserInfoEndpoint", c.UserInfoEndpoint),
	)
}

// validateEndpoint refuses an endpoint the exchange cannot be built from. The
// query string is appended to this value, so an endpoint that already carries
// one would bury the exchange parameters inside the last existing value rather
// than adding them; and a scheme the HTTP client cannot serve would surface
// only once a request was attempted. Both are configuration faults and are
// reported as such at assembly time.
//
// Plain http is accepted: the exchange has to be pointed at a local test server
// during development, and that server does not serve TLS.
func validateEndpoint(endpoint string) error {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("%w: endpoint is not a valid URL", ErrUnavailable)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%w: endpoint scheme %q is not http or https",
			ErrUnavailable, parsed.Scheme)
	}
	if parsed.Host == "" {
		return fmt.Errorf("%w: endpoint has no host", ErrUnavailable)
	}
	if parsed.RawQuery != "" {
		return fmt.Errorf("%w: endpoint must not carry a query string", ErrUnavailable)
	}
	return nil
}

// secretDisplay reports a secret's presence without revealing its value.
func secretDisplay(secret string) string {
	if secret == "" {
		return ""
	}
	return redactionPlaceholder
}

type verifier struct {
	appID string

	// appSecret is a pointer because fmt calls no method on a verifier held in
	// an unexported field of another struct and prints its fields; of a pointer
	// in a field it prints only the address.
	appSecret *string

	endpoint         string
	refreshEndpoint  string
	userInfoEndpoint string
	client           *http.Client
}

// String renders the verifier with the secret removed.
func (v *verifier) String() string {
	return fmt.Sprintf("wechatverify.Verifier{AppID:%s, AppSecret:%s, Endpoint:%s, "+
		"RefreshEndpoint:%s, UserInfoEndpoint:%s}",
		v.appID, secretDisplay(*v.appSecret), v.endpoint, v.refreshEndpoint, v.userInfoEndpoint)
}

// GoString mirrors String for the %#v verb.
func (v *verifier) GoString() string { return v.String() }

// Format implements fmt.Formatter; see Config.Format.
func (v *verifier) Format(f fmt.State, verb rune) {
	formatRedacted(f, verb, v.String(), v.GoString())
}

// resolveEndpoint applies the default to an empty endpoint and validates the
// result.
func resolveEndpoint(configured, fallback string) (string, error) {
	if configured == "" {
		configured = fallback
	}
	if err := validateEndpoint(configured); err != nil {
		return "", err
	}
	return configured, nil
}

// NewVerifier builds a Verifier. Missing credentials are refused at
// construction time rather than deferred to the first exchange, so a consumer
// that cannot serve WeChat logins learns it at assembly time and can hold a
// closed posture.
func NewVerifier(cfg Config) (Verifier, error) {
	v, err := newVerifier(cfg)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// NewClient builds a Client. It applies exactly the checks NewVerifier does
// and returns the same concrete type.
func NewClient(cfg Config) (Client, error) {
	v, err := newVerifier(cfg)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// newVerifier is the construction NewVerifier and NewClient share. It returns
// the concrete type so neither caller can hand back a typed nil.
func newVerifier(cfg Config) (*verifier, error) {
	if cfg.AppID == "" {
		return nil, fmt.Errorf("%w: application id is not configured", ErrUnavailable)
	}
	if cfg.AppSecret == "" {
		return nil, fmt.Errorf("%w: application secret is not configured", ErrUnavailable)
	}
	if len(cfg.AppSecret) < minAppSecretLength {
		return nil, fmt.Errorf("%w: application secret is shorter than %d bytes",
			ErrUnavailable, minAppSecretLength)
	}

	endpoint, err := resolveEndpoint(cfg.Endpoint, DefaultEndpoint)
	if err != nil {
		return nil, err
	}
	refreshEndpoint, err := resolveEndpoint(cfg.RefreshEndpoint, DefaultRefreshEndpoint)
	if err != nil {
		return nil, err
	}
	userInfoEndpoint, err := resolveEndpoint(cfg.UserInfoEndpoint, DefaultUserInfoEndpoint)
	if err != nil {
		return nil, err
	}

	client := cfg.HTTPClient
	if client == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultTimeout
		}
		client = &http.Client{Timeout: timeout}
	}

	return &verifier{
		appID:            cfg.AppID,
		appSecret:        new(cfg.AppSecret),
		endpoint:         endpoint,
		refreshEndpoint:  refreshEndpoint,
		userInfoEndpoint: userInfoEndpoint,
		// The secret travels in the query string, and a followed redirect
		// puts the previous URL in the Referer header of the request to the
		// new host. A redirect is therefore a response like any other.
		client: backchannel.NoRedirects(client),
	}, nil
}
