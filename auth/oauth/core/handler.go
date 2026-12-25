// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package core

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	authevents "github.com/gonewx/wicket/auth/core/events"
	"github.com/gonewx/wicket/auth/oauth"
	claimspkg "github.com/gonewx/wicket/claims"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/utils"
)

// storeTokens stores the callback tokens in the properties; a package
// variable so tests can inject a failure (see export_test.go).
var storeTokens = auth.StoreTokens

// maxExpiresInSeconds is the largest number of seconds a time.Duration holds.
const maxExpiresInSeconds = int64(math.MaxInt64 / time.Second)

// jsonNumberPattern matches a JSON number and captures its sign, integer part,
// fraction digits and exponent.
var jsonNumberPattern = regexp.MustCompile(`^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$`)

// parseExpiresIn reads an expires_in value: a non-negative integer, or a JSON
// number with an integral value (3600.0, 3.6e3), of at most
// maxExpiresInSeconds. Surrounding white space is ignored. The arithmetic is
// decimal, so the text given is never rounded; TokenResponse may already have
// rounded an unquoted JSON number to float64. A negative zero is zero.
func parseExpiresIn(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)

	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		var ok bool
		if seconds, ok = parseIntegralJsonNumber(value); !ok {
			return 0, false
		}
	}

	if seconds < 0 || seconds > maxExpiresInSeconds {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

// parseIntegralJsonNumber returns the value of a non-negative JSON number that
// is integral and fits an int64.
func parseIntegralJsonNumber(value string) (int64, bool) {
	match := jsonNumberPattern.FindStringSubmatch(value)
	if match == nil {
		return 0, false
	}
	sign, integer, fraction, exponentText := match[1], match[2], match[3], match[4]

	// The value is digits * 10^exponent.
	digits := strings.TrimLeft(integer+fraction, "0")
	if digits == "" {
		return 0, true
	}
	if sign != "" {
		return 0, false
	}

	exponent := 0
	if exponentText != "" {
		var err error
		if exponent, err = strconv.Atoi(exponentText); err != nil {
			return 0, false
		}
	}
	significant := strings.TrimRight(digits, "0")
	// Bound the exponent before adjusting it, so the sum cannot overflow.
	if exponent > len(value)+19 || exponent < -len(value) {
		return 0, false
	}
	exponent += len(digits) - len(significant) - len(fraction)
	if exponent < 0 || len(significant)+exponent > 19 {
		return 0, false
	}

	parsed, err := strconv.ParseInt(significant+strings.Repeat("0", exponent), 10, 64)
	return parsed, err == nil
}

type HandlerOverride interface {
	ExchangeCode(ctx *CodeExchangeContext) (*oauth.TokenResponse, error)
	CreateTicket(identity *claimspkg.ClaimsIdentity, properties *auth.Properties, tokens *oauth.TokenResponse) (*auth.Ticket, error)
	BuildChallengeUrl(properties *auth.Properties, redirectUri string) (string, error)
	FormatScope(scopes []string) string
}

type Handler[T oauth.Options[T]] struct {
	*authcore.RemoteHandler[T]
	override HandlerOverride
}

func NewHandler[T oauth.Options[T]](
	opts optspkg.OptionsMonitor[T],
	logger *slog.Logger,
	clock services.SystemClock,
) *Handler[T] {
	h := &Handler[T]{}

	h.RemoteHandler = authcore.NewRemoteHandler(opts, logger, clock, h, h).(*authcore.RemoteHandler[T])

	return h
}

func (h *Handler[T]) Override(override HandlerOverride) {
	h.override = override
}

func (h *Handler[T]) Events() *Events[T] {
	return h.Handler.Events.(*Events[T])
}

func (h *Handler[T]) SetEvents(e *Events[T]) {
	h.Handler.Events = e
}

// CreateEvents Creates a new instance of the events instance.
func (h *Handler[T]) CreateEvents() any {
	return NewEvents[T]()
}

func (h *Handler[T]) ClaimsIssuer() string {

	if h.Options.ClaimsIssuer() != "" {
		return h.Options.ClaimsIssuer()
	} else {
		return h.Scheme.Name
	}
}

func (h *Handler[T]) HandleRemoteAuthenticate() (*auth.HandleRequestResult, error) {
	query := h.Request().URL.Query()

	state := query.Get("state")
	properties := h.Options.StateDataFormat().Unprotect(state)

	if properties == nil {
		return auth.HandleRequestFail(fmt.Errorf("The oauth state was missing or invalid."), nil), nil
	}

	// OAuth2 10.12 CSRF
	ok, err := h.ValidateCorrelationId(properties)

	if err != nil {
		return nil, err
	}

	if !ok {
		return auth.HandleRequestFail(fmt.Errorf("Correlation failed."), properties), nil
	}

	error := query.Get("error")
	if strings.TrimSpace(error) != "" {
		// Note: access_denied errors are special protocol errors indicating the user didn't
		// approve the authorization demand requested by the remote authorization server.
		// Since it's a frequent scenario (that is not caused by incorrect configuration),
		// denied errors are handled differently using HandleAccessDeniedErrorAsync().
		// Visit https://tools.ietf.org/html/rfc6749#section-4.1.2.1 for more information.
		errorDescription := query.Get("error_description")
		errorUri := query.Get("error_uri")
		if error == "access_denied" {
			result, err := h.HandleAccessDeniedError(properties)
			if err != nil {
				return nil, err
			}
			// An event-built result may leave the embedded Result nil; HandleRequest
			// judges it.
			if result.Result == nil || !result.None {
				return result, nil
			}

			deniedEx := fmt.Errorf("Access was denied by the resource owner or by the remote server. %s, %s, %s", error, errorDescription, errorUri)

			return auth.HandleRequestFail(deniedEx, properties), nil
		}

		failureMessage := strings.Builder{}
		failureMessage.WriteString(error)
		if errorDescription != "" {
			failureMessage.WriteString(";Description=")
			failureMessage.WriteString(errorDescription)
		}
		if errorUri != "" {
			failureMessage.WriteString(";Uri=")
			failureMessage.WriteString(errorUri)
		}
		ex := fmt.Errorf("%s", failureMessage.String())

		return auth.HandleRequestFail(ex, properties), nil
	}

	code := query.Get("code")

	if strings.TrimSpace(code) == "" {
		return auth.HandleRequestFail(fmt.Errorf("Code was not found."), properties), nil
	}

	codeExchangeContext := NewCodeExchangeContext(properties, code, h.BuildRedirectUri(authcore.EncodeCallbackPath(h.Options.CallbackPath())))
	tokens, err := h.override.ExchangeCode(codeExchangeContext)
	if err != nil {
		// A code exchange error (for example a backchannel transport failure)
		// fails the external login leg: the original error reaches
		// RemoteFailure with the callback properties.
		return auth.HandleRequestFail(err, properties), nil
	}

	if tokens.Error != nil {
		return auth.HandleRequestFail(tokens.Error, properties), nil
	}

	if strings.TrimSpace(tokens.AccessToken) == "" {
		return auth.HandleRequestFail(fmt.Errorf("Failed to retrieve access token."), properties), nil
	}

	identity := claimspkg.NewClaimsIdentity(
		claimspkg.WithAuthenticationType(h.ClaimsIssuer()),
	)

	if h.Options.SaveTokens() {
		authTokens := make([]*auth.Token, 0)
		authTokens = append(authTokens, &auth.Token{Name: "access_token", Value: tokens.AccessToken})
		if strings.TrimSpace(tokens.RefreshToken) != "" {
			authTokens = append(authTokens, &auth.Token{Name: "refresh_token", Value: tokens.RefreshToken})
		}

		if strings.TrimSpace(tokens.TokenType) != "" {
			authTokens = append(authTokens, &auth.Token{Name: "token_type", Value: tokens.TokenType})
		}

		if strings.TrimSpace(tokens.ExpiresIn) != "" {
			if lifetime, ok := parseExpiresIn(tokens.ExpiresIn); ok {
				// https://www.w3.org/TR/xmlschema-2/#dateTime
				// https://msdn.microsoft.com/en-us/library/az4se3k1(v=vs.110).aspx
				expiresAt := h.Clock.Now().Add(lifetime)
				authTokens = append(authTokens, &auth.Token{Name: "expires_at", Value: expiresAt.Format(time.RFC3339)})
			} else {
				// An unusable expires_in only leaves expires_at out; the login
				// continues. The upstream value is not logged.
				h.Logger.Warn("The expires_in value of the token response is not usable; expires_at is not saved.")
			}
		}

		err = storeTokens(properties, authTokens)
		if err != nil {
			// A token storage error fails the external login leg through
			// RemoteFailure.
			return auth.HandleRequestFail(err, properties), nil
		}
	}

	ticket, err := h.override.CreateTicket(identity, properties, tokens)
	if err != nil {
		// Any CreateTicket error (for example an OnCreatingTicket veto or a
		// user information failure) fails the external login leg: the original
		// error reaches RemoteFailure with the callback properties instead of
		// an invalid return state.
		return auth.HandleRequestFail(err, properties), nil
	}

	if ticket != nil {
		return auth.HandleRequestSuccess(ticket), nil
	}

	return auth.HandleRequestFail(fmt.Errorf("Failed to retrieve user information from remote server."), properties), nil
}

// ExchangeCode Exchanges the authorization code for a authorization token from the remote provider.
func (h *Handler[T]) ExchangeCode(ctx *CodeExchangeContext) (*oauth.TokenResponse, error) {
	tokenRequestParameters := url.Values{}
	tokenRequestParameters.Add("client_id", h.Options.ClientId())
	tokenRequestParameters.Add("redirect_uri", ctx.RedirectUri)
	tokenRequestParameters.Add("client_secret", h.Options.ClientSecret())
	tokenRequestParameters.Add("code", ctx.Code)
	tokenRequestParameters.Add("grant_type", "authorization_code")

	// PKCE https://tools.ietf.org/html/rfc7636#section-4.5, see BuildChallengeUrl
	codeVerifier := ctx.Properties.Items[oauth.CodeVerifierKey]
	if codeVerifier != "" {
		tokenRequestParameters.Add(oauth.CodeVerifierKey, codeVerifier)
		delete(ctx.Properties.Items, oauth.CodeVerifierKey)
	}

	requestMessage, err := http.NewRequest(http.MethodPost, h.Options.TokenEndpoint(), strings.NewReader(tokenRequestParameters.Encode()))
	if err != nil {
		return nil, err
	}

	requestMessage.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	requestMessage.Header.Set("Accept", "application/json")
	response, err := sendTokenRequest(h.Request().Context(), h.Options.Backchannel(), requestMessage)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return nil, err
		}
		return oauth.Success(string(body)), nil
	}

	reason, err := display(response)
	if err != nil {
		return nil, err
	}

	error := fmt.Errorf("OAuth token endpoint failure: %s", reason)
	return oauth.Failed(error), nil
}

func display(response *http.Response) (string, error) {
	output := strings.Builder{}
	output.WriteString("Status: ")
	output.WriteString(response.Status)
	output.WriteString(";Headers: ")

	for key, values := range response.Header {
		for _, value := range values {
			output.WriteString(key)
			output.WriteString(": ")
			output.WriteString(value)
			output.WriteString("\r\n")
		}
	}
	output.WriteString(";Body: ")
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	output.WriteString(string(body))
	output.WriteString(";")

	return output.String(), nil
}

// CreateTicket Creates an Ticket from the specified tokens.
func (h *Handler[T]) CreateTicket(identity *claimspkg.ClaimsIdentity, properties *auth.Properties, tokens *oauth.TokenResponse) (*auth.Ticket, error) {
	ctx, err := NewCreatingTicketContext(claimspkg.NewClaimsPrincipal(
		claimspkg.WithClaimsPrincipalIdentity(identity),
	), properties, h.Request(), h.Response(), h.Scheme, h.Options, h.Options.Backchannel(), tokens, "{}")
	if err != nil {
		return nil, err
	}

	if err := h.Events().CreatingTicket(ctx); err != nil {
		return nil, err
	}

	return auth.NewTicket(ctx.Principal, h.Scheme.Name, ctx.Properties()), nil
}

// returnPath returns the path of the default return address after login, in
// percent-encoded form: the feature's OriginalPath, as it is, when a feature is
// set, otherwise the escaped request path. OriginalPath itself is not used as
// it returns the decoded path without a feature. The result may be non-local
// (such as "//host/x"); HandleChallenge checks the complete address.
func (h *Handler[T]) returnPath() string {
	if feature := authcore.FeatureFrom(h.Request().Context()); feature != nil {
		return feature.OriginalPath()
	}
	return h.Request().URL.EscapedPath()
}

func (h *Handler[T]) HandleChallenge(properties *auth.Properties) error {
	if properties.RedirectUri() == nil || strings.TrimSpace(*properties.RedirectUri()) == "" {
		redirectUri := h.OriginalPathBase() + h.returnPath()
		if rawQuery := h.Request().URL.RawQuery; rawQuery != "" {
			redirectUri += "?" + rawQuery
		}
		// A non-local address, such as the protocol-relative "//host/x", would
		// make the redirect after login leave the site. So would a raw backslash
		// in the path: http.Redirect removes dot segments, which turns
		// "/./\host" into "/\host", and browsers read that as "//host".
		path, _, _ := strings.Cut(redirectUri, "?")
		if redirectUri != "" && (!utils.IsLocalUrl(redirectUri) || strings.Contains(path, `\`)) {
			redirectUri = "/"
		}
		properties.SetRedirectUri(&redirectUri)
	}
	cookiet := h.Response().Header().Get("Set-Cookie")

	h.Logger.Debug("HandleChallenge show cookie.", slog.String("Cookie", cookiet))

	// OAuth2 10.12 CSRF
	if err := h.GenerateCorrelationId(properties); err != nil {
		return err
	}

	authorizationEndpoint, err := h.override.BuildChallengeUrl(properties, h.BuildRedirectUri(authcore.EncodeCallbackPath(h.Options.CallbackPath())))
	if err != nil {
		return err
	}
	redirectContext := authevents.NewRedirectContext[T](h.Request(), h.Response(), h.Scheme, h.Options, properties, authorizationEndpoint)
	if err := h.Events().RedirectToAuthorizationEndpoint(redirectContext); err != nil {
		return fmt.Errorf("An error was returned from the RedirectToAuthorizationEndpoint event. %w", err)
	}

	location := h.Response().Header().Get("Location")
	if location == "" {
		location = "(not set)"
	}
	cookie := h.Response().Header().Get("Set-Cookie")
	if cookie == "" {
		cookie = "(not set)"
	}
	h.Logger.Debug("HandleChallenge with Location and Set-Cookie.", slog.String("Location", location), slog.String("Cookie", cookie))

	return nil
}

// BuildChallengeUrl Constructs the OAuth challenge url.
func (h *Handler[T]) BuildChallengeUrl(properties *auth.Properties, redirectUri string) (string, error) {
	scopeParameter, ok := properties.GetParameter(oauth.ScopeKey).([]string)
	if !ok {
		scopeParameter = nil
	}

	scope := ""

	if scopeParameter != nil {
		scope = h.override.FormatScope(scopeParameter)
	} else {
		scopes := make([]string, len(h.Options.Scope()))
		for i, s := range h.Options.Scope() {
			scopes[i] = s
		}

		scope = h.override.FormatScope(scopes)
	}

	authorizationEndpoint := h.Options.AuthorizationEndpoint()
	ep, err := url.Parse(authorizationEndpoint)
	if err != nil {
		return "", err
	}
	parameters := ep.Query()
	parameters.Add("client_id", h.Options.ClientId())
	parameters.Add("scope", scope)
	parameters.Add("response_type", "code")
	parameters.Add("redirect_uri", redirectUri)

	if h.Options.UsePkce() {
		bytes, err := utils.CreateRandomKey(32)
		if err != nil {
			return "", err
		}

		codeVerifier := base64.RawURLEncoding.EncodeToString(bytes)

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
		return "", fmt.Errorf("oauth: protecting state: %w", err)
	}
	parameters["state"] = []string{state}

	ep.RawQuery = parameters.Encode()

	return ep.String(), nil
}

// FormatScope Format a list of OAuth scopes.
func (h *Handler[T]) FormatScope(scopes []string) string {
	// OAuth2 3.3 space separated
	return strings.Join(scopes, " ")
}
