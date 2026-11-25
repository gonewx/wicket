// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package auth

import (
	"net/http"
	"strings"

	"github.com/gonewx/wicket/claims"
)

// Properties carries authentication state across a request. It holds two layers
// of data with distinct persistence rules: Items (string keyed strings) is the
// serializable, cross-request layer, while parameters is an in-process-only
// layer that is never serialized. Typed properties (persistence, redirect,
// issued/expires timestamps, refresh) are not separate fields; they are encoded
// as reserved-key entries inside Items.
type Properties struct {
	Items      map[string]string
	parameters map[string]any
}

func NewProperties() *Properties {
	return &Properties{
		Items:      map[string]string{},
		parameters: map[string]any{},
	}
}

// GetTokens returns the tokens saved by StoreTokens, in the order their names
// were stored. A listed name without a stored value entry is skipped, while an
// empty value is kept. A token whose name contains ";" cannot be read back. It
// returns nil when there are no stored tokens, and does not modify Items.
func (p *Properties) GetTokens() []*Token {
	if p == nil {
		return nil
	}
	names, ok := p.Items[TokenNamesKey]
	if !ok {
		return nil
	}

	var tokens []*Token
	for _, name := range strings.Split(names, ";") {
		if value, ok := p.Items[TokenKeyPrefix+name]; ok {
			tokens = append(tokens, &Token{Name: name, Value: value})
		}
	}
	return tokens
}

type Result struct {
	Ticket     *Ticket
	Principal  *claims.ClaimsPrincipal
	Properties *Properties
	Failure    error
	None       bool
}

func (r *Result) Succeeded() bool {
	return r != nil && r.Ticket != nil
}

func NoResult() *Result {
	return &Result{None: true}
}

type Scheme struct {
	Name        string
	HandlerType string
	// HandlesRequests marks a scheme whose handler participates in request
	// processing (for example a remote callback), so the middleware can
	// enumerate it ahead of the default authentication pass.
	HandlesRequests bool
}

func NewScheme(name string, handlerType string) *Scheme {
	return &Scheme{Name: name, HandlerType: handlerType}
}

// NewRequestHandlerScheme builds a scheme whose handler participates in request
// processing — an external identity provider callback, for instance — so the
// middleware enumerates it for the request-handler dispatch that follows the
// default authenticate pass. It sets the request-handling capability that the
// dynamic subsystem assigns to its runtime provider schemes, giving static
// registrations the same standing.
func NewRequestHandlerScheme(name string, handlerType string) *Scheme {
	return &Scheme{Name: name, HandlerType: handlerType, HandlesRequests: true}
}

// ExternalLoginFailedError is the stable, neutral error code the middleware
// appends as the error query parameter when an external login leg fails and a
// failure redirect path is configured. It is a single wicket signal to the
// consuming application covering every non-completing failure of the leg —
// token exchange, correlation, userinfo, and an unhandled provider
// access_denied alike — so the consumer can render its own failure page. It
// does not distinguish the underlying cause; that detail stays in the log.
const ExternalLoginFailedError = "external_login_failed"

type Options struct {
	DefaultScheme             string
	DefaultAuthenticateScheme string
	DefaultChallengeScheme    string
	DefaultForbidScheme       string
	DefaultSignInScheme       string
	DefaultSignOutScheme      string
	// ExternalFailurePath, when set, is where the middleware redirects a failed
	// external login leg (token exchange, correlation, or userinfo failure)
	// instead of writing a 500. The consuming application owns the target page
	// and reads the appended error query parameter to render its own message.
	// Empty keeps the default terminal 500 response so an unconfigured failure
	// path is observable at deploy time rather than silently redirecting.
	ExternalFailurePath string
	// UseSeeOtherRedirects, when true, makes the browser redirects the auth
	// package issues on the host side of an external login — the successful
	// callback redirect, the access_denied redirect, the middleware failure
	// redirect, and the default challenge redirect to the authorization
	// endpoint — use 303 See Other instead of 302 Found, so a user agent
	// returning from an upstream form_post never re-submits the POST. It is
	// independent of WicketOptions.UseSeeOtherRedirects, which covers the
	// protocol endpoints only. False keeps the 302 default. The switch is read
	// per request from the wicket request scope (see
	// core.ExternalRedirectStatusCode), so a request outside that scope
	// silently stays 302.
	UseSeeOtherRedirects bool
}

func NewOptions() *Options {
	return &Options{}
}

func (o *Options) New() *Options {
	return NewOptions()
}

type Service interface {
	Authenticate(*http.Request, http.ResponseWriter, string) (*Result, error)
	Challenge(*http.Request, http.ResponseWriter, string, *Properties) error
	Forbid(*http.Request, http.ResponseWriter, string, *Properties) error
	SignIn(*http.Request, http.ResponseWriter, string, *claims.ClaimsPrincipal, *Properties) error
	SignOut(*http.Request, http.ResponseWriter, string, *Properties) error
}

type Handler interface {
	Initialize(*http.Request, http.ResponseWriter, *Scheme) error
	Authenticate() (*Result, error)
	Challenge(*Properties) error
	Forbid(*Properties) error
}

type SignInHandler interface {
	Handler
	SignIn(*claims.ClaimsPrincipal, *Properties) error
}

type SignOutHandler interface {
	Handler
	SignOut(*Properties) error
}

// RequestHandler is a handler that can claim a request and process it instead
// of the downstream pipeline — a remote callback endpoint being the canonical
// case. The middleware asks ShouldHandleRequest whether the handler owns the
// current request, then drives HandleRequest, whose bool reports whether the
// response was written (handled) and the pipeline should short-circuit.
//
// HandleRequest contract:
//   - handled=true means the response has been written; the caller
//     short-circuits and writes nothing further, even when a (post-write)
//     error is returned alongside it.
//   - handled=false, whatever the error, means the response is untouched.
//     Returning (false, err) makes the caller write its own failure response;
//     returning (false, nil) lets the request fall through to the downstream
//     pipeline.
//   - Once anything has been written to the response, HandleRequest must
//     return handled=true (optionally with an error); returning handled=false
//     after writing leads to a second, conflicting response write.
type RequestHandler interface {
	Handler
	ShouldHandleRequest() bool
	HandleRequest() (bool, error)
}

type HandlerProvider interface {
	GetHandler(*http.Request, http.ResponseWriter, string) (Handler, error)
}

type SchemeProvider interface {
	GetAllSchemes() []*Scheme
	GetScheme(string) *Scheme
	GetDefaultAuthenticateScheme() *Scheme
	GetDefaultChallengeScheme() *Scheme
	GetDefaultForbidScheme() *Scheme
	GetDefaultSignInScheme() *Scheme
	GetDefaultSignOutScheme() *Scheme
	AddScheme(*Scheme) error
	TryAddScheme(*Scheme) bool
	RemoveScheme(string) bool
	GetRequestHandlerSchemes() ([]*Scheme, error)
}

type ClaimsTransformation interface {
	Transform(*claims.ClaimsPrincipal) (*claims.ClaimsPrincipal, error)
}
