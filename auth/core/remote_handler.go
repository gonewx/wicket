// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package core

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authevents "github.com/gonewx/wicket/auth/core/events"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/utils"
)

const (
	CorrelationProperty = ".xsrf"
	CorrelationMarker   = "N"
	AuthSchemeKey       = ".AuthScheme"
)

var _ auth.RequestHandler = (*RemoteHandler[*RemoteOptions])(nil)

type RemoteHandler[T auth.RemoteOptions[T]] struct {
	*Handler[T]

	remoteOverride auth.RemoteHandlerOverride
	// correlationCookieBuilder *Builder
}

func NewRemoteHandler[T auth.RemoteOptions[T]](
	opts optspkg.OptionsMonitor[T],
	logger *slog.Logger,
	clock services.SystemClock,
	override auth.HandlerOverride,
	remoteOverride auth.RemoteHandlerOverride,
) auth.Handler {
	h := &RemoteHandler[T]{}
	h.Handler = NewHandler(opts, logger, clock, override).(*Handler[T])

	h.remoteOverride = remoteOverride

	return h
}

// SignInScheme The authentication scheme used by default for signin.
func (h *RemoteHandler[T]) SignInScheme() string {
	return h.Options.SignInScheme()
}

func (h *RemoteHandler[T]) Events() authevents.RemoteEvents[T] {
	return h.Handler.Events.(authevents.RemoteEvents[T])
}

func (h *RemoteHandler[T]) SetEvents(value any) {
	h.Handler.Events = value
}

func (h *RemoteHandler[T]) CreateEvents() any {
	if h.remoteOverride != nil {
		return h.remoteOverride.CreateEvents()
	}
	return NewRemoteEvents[T]()
}

// ShouldHandleRequest Gets a value that determines if the current authentication request should be handled by HandleRequestAsync.
func (h *RemoteHandler[T]) ShouldHandleRequest() bool {
	return h.Options.CallbackPath() == h.Request().URL.Path
}

// / Handles the current authentication request.
func (h *RemoteHandler[T]) HandleRequest() (bool, error) {
	if !h.ShouldHandleRequest() {
		return false, nil
	}

	var ticket *auth.Ticket
	var err error
	var properties *auth.Properties
	authResult, err := h.remoteOverride.HandleRemoteAuthenticate()
	if err != nil || authResult == nil {
		if err != nil {
			// 保留 HandleRemoteAuthenticate 返回的真实失败原因（例如后端换取 token
			// 失败、correlation 读取异常等），避免被下面的通用消息掩盖导致无法定位根因。
			err = fmt.Errorf("Invalid return state, unable to redirect: %w. %w", err, wicket.InvalidOperationException)
		} else {
			err = fmt.Errorf("Invalid return state, unable to redirect. %w", wicket.InvalidOperationException)
		}
	} else {
		if authResult.Handled {
			return true, nil
		} else {
			if authResult.Skipped || authResult.None {
				return false, nil
			} else {
				if !authResult.Succeeded() {
					err = authResult.Failure
					if err == nil {
						err = fmt.Errorf("Invalid return state, unable to redirect. %w", wicket.InvalidOperationException)
					}
					properties = authResult.Properties
				}
			}
		}
		ticket = authResult.Ticket
	}

	if err != nil {
		h.Logger.Info("Error from RemoteAuthentication", slog.String("error", err.Error()))
		// Track whether the event commits a response through its context. An
		// event that writes a response but leaves Result short of Handled would
		// otherwise return (false, err) and the middleware would write its own
		// failure response over it. Only writes made through ctx.Response are
		// visible here: an event closure writing to some other writer it holds
		// directly still double-writes.
		tracker := &responseCommitTracker{ResponseWriter: h.Response()}
		errorContext := authevents.NewRemoteFailureContext(h.Request(), tracker, h.Scheme, h.Options, err)
		errorContext.Properties = properties
		_ = h.Events().RemoteFailure(errorContext)

		if tracker.committed && (errorContext.Result == nil || !errorContext.Result.Handled) {
			// The response is already written, so neither the middleware's
			// failure write nor a fall-through downstream may follow: report it
			// handled, keeping the failure for the caller's log.
			if errorContext.Result != nil && errorContext.Result.Failure != nil {
				err = fmt.Errorf("An error was returned from the RemoteFailure event. %w", errorContext.Result.Failure)
			}
			h.Logger.Warn("The RemoteFailure event wrote a response without marking the result Handled; treating the request as handled.",
				slog.String("scheme", h.Scheme.Name))
			return true, err
		}

		if errorContext.Result != nil {
			if errorContext.Result.Handled {
				return true, nil
			} else {
				if errorContext.Result.Skipped {
					return false, nil
				} else {
					if errorContext.Result.Failure != nil {
						err = fmt.Errorf("An error was returned from the RemoteFailure event. %w", errorContext.Result.Failure)
						return false, err
					}
				}
			}
		}

		if errorContext.Failure != nil {
			return false, fmt.Errorf("An error was encountered while handling the remote login. %w", errorContext.Failure)
		}

	}

	// A RemoteFailure event may clear Failure without setting a Result, and a
	// success result may carry no ticket; either way there is nothing to sign
	// in, so report the failure instead of dereferencing a nil ticket.
	if ticket == nil {
		if err != nil {
			return false, fmt.Errorf("No authentication ticket is available: the RemoteFailure event cleared the failure without a terminal result (Handled, Skipped or Failure) (%w). %w", err, wicket.InvalidOperationException)
		}
		return false, fmt.Errorf("No authentication ticket is available. %w", wicket.InvalidOperationException)
	}

	// We have a ticket if we get here
	ticketContext := authevents.NewTicketReceivedContext(h.Request(), h.Response(), h.Scheme, h.Options, ticket)

	returnUri := ticket.Properties.RedirectUri()

	if returnUri != nil {
		ticketContext.ReturnUri = *returnUri
	}

	ticket.Properties.SetRedirectUri(nil)

	// Mark which provider produced this identity so we can cross-check later in HandleAuthenticateAsync
	ticket.Properties.Items[AuthSchemeKey] = h.Scheme.Name

	_ = h.Events().TicketReceived(ticketContext)

	if ticketContext.Result != nil {
		if ticketContext.Result.Handled {
			h.Logger.Debug("The SigningIn event returned Handled.")
			return true, nil
		} else {
			if ticketContext.Result.Skipped {
				h.Logger.Debug("The SigningIn event returned Skipped.")
				return false, nil
			}
		}
	}

	svc, err := service(h.Request().Context())
	if err != nil {
		return false, err
	}

	if err := svc.SignIn(h.Request(), h.Response(), h.SignInScheme(), ticketContext.Principal, ticketContext.Properties); err != nil {
		return false, err
	}

	// Default redirect path is the base path
	if strings.TrimSpace(ticketContext.ReturnUri) == "" {
		ticketContext.ReturnUri = "/"
	}

	http.Redirect(h.Response(), h.Request(), ticketContext.ReturnUri, ExternalRedirectStatusCode(h.Request().Context()))
	return true, nil
}

func (h *RemoteHandler[T]) HandleAuthenticate() (*auth.Result, error) {
	fail := auth.Fail(fmt.Errorf("Remote authentication does not directly support AuthenticateAsync"))

	// An empty sign-in scheme would make the service fall back to the default
	// authenticate scheme, which may be this remote scheme itself; resolving
	// it would re-enter this handler before its result is cached and recurse
	// without bound. There is no sign-in scheme to read the identity from.
	if h.SignInScheme() == "" {
		return fail, nil
	}

	svc, err := service(h.Request().Context())
	if err != nil {
		return nil, err
	}

	result, err := svc.Authenticate(h.Request(), h.Response(), h.SignInScheme())
	if err != nil {
		return nil, err
	}

	if result == nil {
		return fail, nil
	}

	if result.Failure != nil {
		return result, nil
	}

	// The SignInScheme may be shared with multiple providers, make sure this provider issued the identity.
	ticket := result.Ticket
	if ticket != nil &&
		ticket.Principal != nil &&
		ticket.Properties != nil &&
		ticket.Properties.Items[AuthSchemeKey] == h.Scheme.Name {

		return auth.Success(
			auth.NewTicket(ticket.Principal, h.Scheme.Name, ticket.Properties),
		), nil
	}

	return fail, nil
}

func (h *RemoteHandler[T]) HandleForbidden(properties *auth.Properties) error {
	svc, err := service(h.Request().Context())
	if err != nil {
		return err
	}

	return svc.Forbid(h.Request(), h.Response(), h.Scheme.Name, nil)
}

// generateCorrelationId Produces a cookie containing a nonce used to correlate the current remote authentication request.
func (h *RemoteHandler[T]) GenerateCorrelationId(properties *auth.Properties) error {
	if properties == nil {
		return wicket.ArgumentNullException
	}

	bytes, err := utils.CreateRandomKey(32)
	if err != nil {
		return err
	}

	correlationId := base64.RawURLEncoding.EncodeToString(bytes)

	// Stamp the correlation cookie through the injected clock. Options are cloned
	// per request by the monitor, so the clock is set at the use site rather than
	// once at construction.
	h.Options.CorrelationCookie().SetClock(h.Clock)
	cookieOptions := h.Options.CorrelationCookie().Build(h.Request())

	properties.Items[CorrelationProperty] = correlationId

	cookieName := h.Options.CorrelationCookie().Name() + correlationId

	cookie := &http.Cookie{
		Name:     cookieName,
		Value:    CorrelationMarker,
		Domain:   cookieOptions.Domain,
		Path:     cookieOptions.Path,
		HttpOnly: cookieOptions.HttpOnly,
		Secure:   cookieOptions.Secure,
		SameSite: cookieOptions.SameSite,
	}
	if cookieOptions.Expires != nil {
		cookie.Expires = *cookieOptions.Expires
	}

	if cookieOptions.MaxAge != nil {
		cookie.MaxAge = int(cookieOptions.MaxAge.Seconds())
	}
	http.SetCookie(h.Response(), cookie)

	return nil
}

// validateCorrelationId Validates that the current request correlates wit hthe
func (h *RemoteHandler[T]) ValidateCorrelationId(properties *auth.Properties) (bool, error) {
	if properties == nil {
		return false, wicket.ArgumentNullException
	}

	correlationId := properties.Items[CorrelationProperty]
	if correlationId == "" {
		h.Logger.Warn("CorrelationProperty state property not found.", slog.String("CorrelationProperty", h.Options.CorrelationCookie().Name()))
		return false, nil
	}

	delete(properties.Items, CorrelationProperty)

	cookieName := h.Options.CorrelationCookie().Name() + correlationId

	correlationCookie, err := h.Request().Cookie(cookieName)
	if err != nil {
		// 未找到 correlation cookie（http.ErrNoCookie）属于 correlation 校验失败，
		// 应作为 "Correlation failed." 返回，而不是当成系统级错误向上抛，
		// 与 ASP.NET Core RemoteAuthenticationHandler 的行为保持一致。
		h.Logger.Warn("Correlation cookie not found.", slog.String("CorrelationCookieName", cookieName))
		return false, nil
	}

	if strings.TrimSpace(correlationCookie.Value) == "" {
		h.Logger.Warn("CorrelationProperty state property not found.", slog.String("CorrelationProperty", h.Options.CorrelationCookie().Name()))
		return false, nil
	}

	// Stamp the correlation cookie through the injected clock (see
	// GenerateCorrelationId — set at the use site to survive per-request cloning).
	h.Options.CorrelationCookie().SetClock(h.Clock)
	cookieOptions := h.Options.CorrelationCookie().Build(h.Request())
	cookie := &http.Cookie{
		Name:     cookieName,
		Path:     cookieOptions.Path,
		Domain:   cookieOptions.Domain,
		SameSite: cookieOptions.SameSite,
		Secure:   cookieOptions.Secure,
		Expires:  time.Unix(0, 0),
		HttpOnly: cookieOptions.HttpOnly,
	}
	http.SetCookie(h.Response(), cookie)

	if correlationCookie.Value != CorrelationMarker {
		h.Logger.Warn("The correlation cookie value did not match the expected value.", slog.String("CorrelationCookieName", cookieName), slog.String("CorrelationCookieValue", correlationCookie.Value))
		return false, nil
	}

	return true, nil
}

// / Derived types may override this method to handle access denied errors.
func (h *RemoteHandler[T]) HandleAccessDeniedError(properties *auth.Properties) (*auth.HandleRequestResult, error) {
	h.Logger.Info("Access was denied by the resource owner or by the remote server.")

	ctx := authevents.NewAccessDeniedContext(h.Request(), h.Response(), h.Scheme, h.Options)
	ctx.AccessDeniedPath = h.Options.AccessDeniedPath()
	ctx.Properties = properties

	if properties.RedirectUri() != nil {
		ctx.ReturnUrl = *properties.RedirectUri()
	}

	ctx.ReturnUrlParameter = h.Options.ReturnUrlParameter()

	_ = h.Events().AccessDenied(ctx)

	if ctx.Result != nil {
		if ctx.Result.Handled {
			h.Logger.Debug("The AccessDenied event returned Handled.")
		} else {
			if ctx.Result.Skipped {
				h.Logger.Debug("The AccessDenied event returned Skipped.")
			}
		}

		return ctx.Result, nil
	}

	// If an access denied endpoint was specified, redirect the user agent.
	// Otherwise, invoke the RemoteFailure event for further processing.
	if ctx.AccessDeniedPath != "" {
		uri := ctx.AccessDeniedPath
		if strings.TrimSpace(ctx.ReturnUrlParameter) != "" &&
			strings.TrimSpace(ctx.ReturnUrl) != "" {

			uri = utils.AddQuery(uri, ctx.ReturnUrlParameter, ctx.ReturnUrl)
		}
		http.Redirect(h.Response(), h.Request(), h.BuildRedirectUri(uri), ExternalRedirectStatusCode(h.Request().Context()))

		return auth.Handle(), nil
	}

	return auth.HandleRequestNoResult(), nil
}

// responseCommitTracker wraps the response writer handed to the RemoteFailure
// event and records whether the event committed a response through it.
// Informational 1xx headers (other than 101 Switching Protocols) do not commit
// the response.
type responseCommitTracker struct {
	http.ResponseWriter
	committed bool
}

func (w *responseCommitTracker) WriteHeader(code int) {
	if code < 100 || code >= 200 || code == http.StatusSwitchingProtocols {
		w.committed = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseCommitTracker) Write(b []byte) (int, error) {
	w.committed = true
	return w.ResponseWriter.Write(b)
}

// Flush flushes the underlying writer when it supports flushing; a successful
// flush sends the headers and so commits the response.
func (w *responseCommitTracker) Flush() {
	_ = w.FlushError()
}

// FlushError is the variant http.ResponseController prefers over Flush, so a
// controller flush through the tracker reports when the underlying writer
// cannot flush instead of silently succeeding.
func (w *responseCommitTracker) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil {
		w.committed = true
	}
	return err
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (w *responseCommitTracker) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
