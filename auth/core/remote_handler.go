// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package core

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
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
	// Track whether the remote authenticate step commits a response through
	// h.Response(), so no path below reports the leg unhandled and lets the
	// middleware or the pipeline downstream write over it, nor signs in and
	// redirects over it.
	authTracker, authResult, err := h.handleRemoteAuthenticateTracked()
	// An AccessDenied event error fails the external login leg like the other
	// remote events: it is returned as is, never wrapped as an invalid return
	// state nor handed to the RemoteFailure event.
	var eventErr *remoteEventError
	if errors.As(err, &eventErr) {
		return eventErr.committed || authTracker.committed, err
	}
	if err != nil || authResult == nil {
		if err != nil {
			// 保留 HandleRemoteAuthenticate 返回的真实失败原因（例如 correlation
			// 读取异常等），避免被下面的通用消息掩盖导致无法定位根因。
			err = fmt.Errorf("Invalid return state, unable to redirect: %w. %w", err, wicket.InvalidOperationException)
		} else {
			err = fmt.Errorf("Invalid return state, unable to redirect. %w", wicket.InvalidOperationException)
		}
	} else {
		// A host-built result may leave the embedded Result nil; unless Handled
		// or Skipped it is a failure without a ticket.
		inner := authResult.Result
		if authResult.Handled {
			return true, nil
		} else {
			if authResult.Skipped || (inner != nil && inner.None) {
				if authTracker.committed {
					// The response is final: falling through would let the
					// pipeline downstream write over it.
					h.Logger.Warn("The remote authenticate step wrote a response before returning Skipped or None; treating the request as handled.",
						slog.String("scheme", h.Scheme.Name))
					return true, nil
				}
				return false, nil
			} else {
				if !inner.Succeeded() {
					if inner != nil {
						err = inner.Failure
						properties = inner.Properties
					}
					if err == nil {
						err = fmt.Errorf("Invalid return state, unable to redirect. %w", wicket.InvalidOperationException)
					}
				}
			}
		}
		if inner != nil {
			ticket = inner.Ticket
		}
	}

	if err != nil {
		h.Logger.Info("Error from RemoteAuthentication", slog.String("error", err.Error()))
		// Track whether the event commits a response through its context. An
		// event that writes a response but leaves Result short of Handled would
		// otherwise return (false, err) and the middleware would write its own
		// failure response over it. Only writes made through ctx.Response are
		// visible here: an event closure writing to some other writer it holds
		// directly still double-writes. A response the remote authenticate
		// step already committed counts as committed from the start; the event
		// still runs and nothing stops it writing again.
		tracker := &responseCommitTracker{ResponseWriter: h.Response(), committed: authTracker.committed}
		errorContext := authevents.NewRemoteFailureContext(h.Request(), tracker, h.Scheme, h.Options, err)
		errorContext.Properties = properties
		if eventErr := h.Events().RemoteFailure(errorContext); eventErr != nil {
			// An event error fails the leg whatever Result says; a response the
			// event already wrote must not be written over.
			return tracker.committed, fmt.Errorf("An error was returned from the RemoteFailure event. %w (remote failure: %w)", eventErr, err)
		}

		if tracker.committed && (errorContext.Result == nil || !errorContext.Result.Handled) {
			// The response is already written, so neither the middleware's
			// failure write nor a fall-through downstream may follow: report it
			// handled, keeping the failure for the caller's log.
			if result := errorContext.Result; result != nil && result.Result != nil && result.Failure != nil {
				err = fmt.Errorf("An error was returned from the RemoteFailure event. %w", result.Failure)
			}
			if authTracker.committed {
				h.Logger.Warn("The remote authenticate step wrote a response before failing; treating the request as handled.",
					slog.String("scheme", h.Scheme.Name))
			} else {
				h.Logger.Warn("The RemoteFailure event wrote a response without marking the result Handled; treating the request as handled.",
					slog.String("scheme", h.Scheme.Name))
			}
			return true, err
		}

		if errorContext.Result != nil {
			if errorContext.Result.Handled {
				return true, nil
			} else {
				if errorContext.Result.Skipped {
					return false, nil
				} else {
					// A nil embedded Result carries no failure of its own: the
					// original failure is reported below.
					if inner := errorContext.Result.Result; inner != nil && inner.Failure != nil {
						err = fmt.Errorf("An error was returned from the RemoteFailure event. %w", inner.Failure)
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

	// A host-built ticket may leave Properties nil; default them as
	// auth.NewTicket does, so the event, the marker and the sign-in share one
	// instance.
	if ticket.Properties == nil {
		ticket.Properties = auth.NewProperties()
	}

	// We have a ticket if we get here. As for RemoteFailure, only the writer
	// handed to the event is tracked; the sign-in and redirect below write to
	// h.Response() directly. A response the remote authenticate step already
	// committed counts as committed from the start; the event still runs and
	// nothing stops it writing again.
	ticketTracker := &responseCommitTracker{ResponseWriter: h.Response(), committed: authTracker.committed}
	ticketContext := authevents.NewTicketReceivedContext(h.Request(), ticketTracker, h.Scheme, h.Options, ticket)

	returnUri := ticket.Properties.RedirectUri()

	if returnUri != nil {
		ticketContext.ReturnUri = *returnUri
	}

	ticket.Properties.SetRedirectUri(nil)

	// Mark which provider produced this identity so we can cross-check later in
	// HandleAuthenticate; SetString allocates nil Items.
	ticket.Properties.SetString(AuthSchemeKey, &h.Scheme.Name)

	if eventErr := h.Events().TicketReceived(ticketContext); eventErr != nil {
		return ticketTracker.committed, fmt.Errorf("An error was returned from the TicketReceived event. %w", eventErr)
	}

	if ticketTracker.committed && (ticketContext.Result == nil || !ticketContext.Result.Handled) {
		// The step or the event wrote a response and the result is not Handled:
		// the response is final, so neither sign in nor redirect over it.
		attrs := []any{slog.String("scheme", h.Scheme.Name)}
		if result := ticketContext.Result; result != nil && result.Result != nil && result.Failure != nil {
			attrs = append(attrs, slog.String("failure", result.Failure.Error()))
		}
		if authTracker.committed {
			h.Logger.Warn("The remote authenticate step wrote a response before returning success; not signing in and treating the request as handled.", attrs...)
		} else {
			h.Logger.Warn("The TicketReceived event wrote a response without marking the result Handled; treating the request as handled.", attrs...)
		}
		return true, nil
	}

	if ticketContext.Result != nil {
		if ticketContext.Result.Handled {
			h.Logger.Debug("The SigningIn event returned Handled.")
			return true, nil
		} else {
			if ticketContext.Result.Skipped {
				h.Logger.Debug("The SigningIn event returned Skipped.")
				return false, nil
			} else {
				// A host-built result may leave the embedded Result nil.
				inner := ticketContext.Result.Result
				if inner != nil && inner.Failure != nil {
					return false, fmt.Errorf("An error was returned from the TicketReceived event. %w", inner.Failure)
				}
				if inner == nil || inner.Ticket == nil {
					// Not a success: signing in would bypass the event's decision.
					return false, fmt.Errorf("An error was returned from the TicketReceived event. The result is not Handled or Skipped and carries neither a failure nor a ticket. %w", wicket.InvalidOperationException)
				}
			}
		}
	}

	// Whoever left the principal nil (the event or the remote authenticate
	// step), there is no one to sign in.
	if ticketContext.Principal == nil {
		return false, fmt.Errorf("No principal is available to sign in after the TicketReceived event. %w", wicket.InvalidOperationException)
	}

	// The event cleared the properties; a sign-in handler may dereference them,
	// so reject instead of passing nil on.
	if ticketContext.Properties == nil {
		return false, fmt.Errorf("No properties are available to sign in with after the TicketReceived event. %w", wicket.InvalidOperationException)
	}

	svc, err := service(h.Request().Context())
	if err != nil {
		return false, err
	}

	// The event may have replaced or edited the properties so that they lack the
	// provider marker or carry another scheme's, which HandleAuthenticate would
	// reject; SetString allocates nil Items.
	ticketContext.Properties.SetString(AuthSchemeKey, &h.Scheme.Name)

	// Sign in as ticketContext says: its Principal and Properties are what
	// count. A ticket in ticketContext.Result only lets the sign-in proceed;
	// its principal and properties are ignored.
	if err := svc.SignIn(h.Request(), h.Response(), h.SignInScheme(), ticketContext.Principal, ticketContext.Properties); err != nil {
		return false, err
	}

	// Default redirect path is the base path
	if strings.TrimSpace(ticketContext.ReturnUri) == "" {
		ticketContext.ReturnUri = "/"
	}

	http.Redirect(h.Response(), h.Request(), escapeRedirectPathBackslashes(ticketContext.ReturnUri), ExternalRedirectStatusCode(h.Request().Context()))
	return true, nil
}

// escapeRedirectPathBackslashes returns returnUri with every raw backslash
// before the first "?" replaced by "%5C" when returnUri is local according to
// utils.IsLocalUrl, or when http.Redirect treats it as a relative reference
// (url.Parse succeeds and both Scheme and Host are empty). http.Redirect joins
// a relative reference to the request's directory and removes dot segments, so
// "/./\other.example", "./\other.example", "x/../\other.example" or
// "///\other.example" would be sent as "/\other.example", which browsers resolve
// to another site. A fragment before the first "?" is escaped too:
// http.Redirect cleans it as part of the path.
//
// When url.Parse rejects returnUri and its first byte that is neither a C0
// control byte (0x00-0x1F) nor a space is "/" or "\", every byte before that
// one is replaced by "%XX" (two upper-case hexadecimal digits), and every ASCII
// control byte (0x00-0x1F, 0x7F) and raw backslash after it and before the first
// "?" as well ("%5C" for a backslash) (DW-588, DW-589). http.Redirect sends such
// values without cleaning; Go trims leading and trailing white space from a
// header value and turns CR and LF into spaces, and browsers strip leading and
// trailing C0 control bytes and spaces and remove TAB, CR and LF anywhere in a
// URL. So "/\t\\other.example", "\t/\\other.example" or " /\t\\other.example"
// would become "/\other.example", another site. Values url.Parse rejects
// without a control byte are covered as well: "//\other.example" is sent as
// "//%5Cother.example".
//
// In every case the query string, "%" and existing sequences such as "%5C" are
// kept as they are. Addresses url.Parse accepts with a scheme
// ("https://other.example/a\b") or a non-empty authority
// ("//other.example/a\b"), and values url.Parse rejects whose first byte that
// is neither a C0 control byte nor a space is not "/" or "\" (or that have no
// such byte before the first "?"), are returned unchanged; a rejected value that
// starts with "/" goes through the encoding above even when it has an authority
// ("//other.example\t/x" becomes "//other.example%09/x").
func escapeRedirectPathBackslashes(returnUri string) string {
	path, query := returnUri, ""
	if i := strings.IndexByte(returnUri, '?'); i >= 0 {
		path, query = returnUri[:i], returnUri[i:]
	}
	if utils.IsLocalUrl(returnUri) || isRelativeRedirectReference(returnUri) {
		return strings.ReplaceAll(path, `\`, "%5C") + query
	}
	if _, err := url.Parse(returnUri); err == nil {
		return returnUri
	}
	// Browsers skip leading C0 control bytes and spaces (WHATWG URL), so the
	// first other byte decides whether the value is read as a path or an
	// authority.
	lead := 0
	for lead < len(path) && path[lead] <= ' ' {
		lead++
	}
	if lead == len(path) || (path[lead] != '/' && path[lead] != '\\') {
		return returnUri
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(returnUri) + 8)
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch {
		case i < lead || c < 0x20 || c == 0x7f || c == '\\':
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(query)
	return b.String()
}

// isRelativeRedirectReference reports whether http.Redirect handles value as a
// relative reference, that is url.Parse succeeds and yields neither a scheme
// nor a host.
func isRelativeRedirectReference(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "" && u.Host == ""
}

// handleRemoteAuthenticateTracked calls the remote authenticate step with
// h.Response() wrapped in a responseCommitTracker, restoring the writer as
// soon as the step returns (or panics), so the events, sign in and redirect
// that follow keep writing to the original writer. Only writes the step makes
// through h.Response() during the call are seen. During the step h.Response()
// is a *responseCommitTracker, which reaches the original writer only through
// http.ResponseController (Unwrap): an override that type-asserts h.Response()
// to a concrete writer type or to http.Hijacker sees the tracker instead.
func (h *RemoteHandler[T]) handleRemoteAuthenticateTracked() (*responseCommitTracker, *auth.HandleRequestResult, error) {
	original := h.response
	tracker := &responseCommitTracker{ResponseWriter: original}
	h.response = tracker
	defer func() { h.response = original }()

	result, err := h.remoteOverride.HandleRemoteAuthenticate()
	return tracker, result, err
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

// HandleForbidden answers a forbid of this remote scheme with 403. Handler.Forbid
// has already forwarded it when ForwardForbid (or ForwardDefault) resolves to
// another scheme; forbidding through the service again under this scheme's
// name would resolve the same cached handler and recurse without bound.
func (h *RemoteHandler[T]) HandleForbidden(properties *auth.Properties) error {
	return h.Handler.HandleForbidden(properties)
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

	properties.SetString(CorrelationProperty, &correlationId)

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

	return h.startLogin(properties, cookie)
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

	correlationCookie, err := h.finishLogin(properties, cookieName)
	if errors.Is(err, ErrRemoteLoginExpired) {
		return false, err
	}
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
	cookieOptions := h.correlationCookieOptions()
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
//
// The result is nil whenever the error is non-nil. An AccessDenied event error
// is returned as an error HandleRequest recognizes; a RemoteHandlerOverride
// that calls this method from HandleRemoteAuthenticate must return that error
// unchanged or wrapped with %w, otherwise HandleRequest treats it as an
// ordinary HandleRemoteAuthenticate failure (an invalid return state handed
// to the RemoteFailure event).
//
// A non-nil result set by the AccessDenied event is returned as is, so its
// embedded Result may be nil: check it before reading None, Failure or Ticket.
func (h *RemoteHandler[T]) HandleAccessDeniedError(properties *auth.Properties) (*auth.HandleRequestResult, error) {
	h.Logger.Info("Access was denied by the resource owner or by the remote server.")

	// Track whether the event commits a response through its context, as for
	// RemoteFailure; the AccessDeniedPath redirect below writes to h.Response().
	tracker := &responseCommitTracker{ResponseWriter: h.Response()}
	ctx := authevents.NewAccessDeniedContext(h.Request(), tracker, h.Scheme, h.Options)
	ctx.AccessDeniedPath = h.Options.AccessDeniedPath()
	ctx.Properties = properties

	if properties.RedirectUri() != nil {
		ctx.ReturnUrl = *properties.RedirectUri()
	}

	ctx.ReturnUrlParameter = h.Options.ReturnUrlParameter()

	if eventErr := h.Events().AccessDenied(ctx); eventErr != nil {
		return nil, &remoteEventError{
			err:       fmt.Errorf("An error was returned from the AccessDenied event. %w", eventErr),
			committed: tracker.committed,
		}
	}

	if tracker.committed && (ctx.Result == nil || !ctx.Result.Handled) {
		// The event wrote a response without marking the result Handled: the
		// response is final, so neither redirect to AccessDeniedPath nor fall
		// through to RemoteFailure or downstream.
		attrs := []any{slog.String("scheme", h.Scheme.Name)}
		if result := ctx.Result; result != nil && result.Result != nil && result.Failure != nil {
			attrs = append(attrs, slog.String("failure", result.Failure.Error()))
		}
		h.Logger.Warn("The AccessDenied event wrote a response without marking the result Handled; treating the request as handled.", attrs...)
		return auth.Handle(), nil
	}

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

// remoteEventError carries an error returned by a remote event raised below
// HandleRemoteAuthenticate (the AccessDenied event) up to HandleRequest,
// together with whether the event committed a response. HandleRequest returns
// it as the leg's failure instead of wrapping it as an invalid return state
// and raising RemoteFailure.
type remoteEventError struct {
	err       error
	committed bool
}

func (e *remoteEventError) Error() string { return e.err.Error() }

func (e *remoteEventError) Unwrap() error { return e.err }

// responseCommitTracker wraps the response writer during the remote
// authenticate step, and the writer handed to a remote event (RemoteFailure,
// TicketReceived, AccessDenied), and records whether a response was committed
// through it. For RemoteFailure and TicketReceived, committed is seeded from
// the step's tracker.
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
