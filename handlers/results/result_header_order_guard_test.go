// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	responses_models "github.com/gonewx/wicket/responses/models"
	services_impl "github.com/gonewx/wicket/services/impl"
	test_common "github.com/gonewx/wicket/test/common"
	validators_models "github.com/gonewx/wicket/validators/models"
	"github.com/stretchr/testify/require"
)

// endSessionCallbackStyle is the inline style of the end session callback
// page: it hides the front-channel logout iframes.
const endSessionCallbackStyle = "iframe{display:none;width:0;height:0;}"

// TestEndSessionCallbackStyleBytesGuard pins the inline style bytes of the end
// session callback page. The CSP inline hash guard recomputes the hash from the
// body, so it stays green on any style text; this test pins the text itself and
// checks the CSP hash is the hash of exactly these bytes.
func TestEndSessionCallbackStyleBytesGuard(t *testing.T) {
	a := require.New(t)

	test := newEndSessionCallbackResultTests()
	test.validationResult.FrontChannelLogoutUrls = []string{"http://foo.com"}

	page := test.subject.getHtml()
	start := strings.Index(page, "<style>")
	a.GreaterOrEqual(start, 0, "no <style> block in %q", page)
	start += len("<style>")
	end := strings.Index(page[start:], "</style>")
	a.GreaterOrEqual(end, 0, "unterminated <style> block in %q", page)
	style := page[start : start+end]

	a.NotContains(style, "{{", "literal double braces are not valid CSS")
	a.Equal(endSessionCallbackStyle, style)

	hash, ok := inlineBlockHash(page, "style")
	a.True(ok)

	a.NoError(test.subject.Execute(test.writer, httptest.NewRequest(http.MethodGet, "https://server", nil)))
	csp := parseCsp(test.writer.Header().Get("Content-Security-Policy"))
	a.Equal([]string{"'" + hash + "'"}, csp["style-src"])
	a.Equal([]string{"'sha256-u+OupXgfekP+x/f6rMdoEAspPCYUtca912isERnoEjY='"}, csp["style-src"])
}

type headerGuardExecutor interface {
	Execute(http.ResponseWriter, *http.Request) error
}

// headerGuardRow is one result scenario of the header order guard. typeName is
// the result type the row covers; contentType and cacheControl are the exact
// values expected on the wire (empty / nil for none).
type headerGuardRow struct {
	name         string
	typeName     string
	method       string
	build        func() headerGuardExecutor
	status       int
	contentType  string
	cacheControl []string
	extra        func(a *require.Assertions, header http.Header)
	// scope is the request scope the result resolves its services from, nil
	// for an empty one.
	scope godi.Provider
}

var noCacheValues = []string{"no-store", "no-cache", "max-age=0"}

func headerGuardRows() []headerGuardRow {
	maxAge := 3600
	jwksMaxAge := 60

	authorizeWithMode := func(mode string, err error) *AuthorizeResult {
		tc := newAuthorizeResultTests()
		tc.response.Error = err
		tc.response.Code = "code"
		tc.response.Request = validators_models.NewValidatedAuthorizeRequest()
		tc.response.Request.ResponseMode = mode
		tc.response.Request.RedirectUri = "https://client/callback"
		tc.response.Request.State = "s1"
		tc.response.Request.ClientId = "client"
		return tc.subject
	}

	interaction := func() (*validators_models.ValidatedAuthorizeRequest, *services_impl.ServerUrls) {
		return newInteractionRequest(), services_impl.NewServerUrls(httptest.NewRequest(http.MethodGet, "https://server", nil))
	}

	requireLocation := func(prefix string) func(a *require.Assertions, header http.Header) {
		return func(a *require.Assertions, header http.Header) {
			a.Truef(strings.HasPrefix(header.Get("Location"), prefix), "location=%s", header.Get("Location"))
		}
	}

	return []headerGuardRow{
		{
			name:     "authorize client error (query)",
			typeName: "AuthorizeClientErrorResult",
			build: func() headerGuardExecutor {
				return &AuthorizeClientErrorResult{AuthorizeResult: authorizeWithMode(wicket.ResponseModesQuery, wicket.AuthorizeErrorsUnmetAuthenticationRequirements)}
			},
			status:       http.StatusFound,
			contentType:  "text/html; charset=utf-8",
			cacheControl: noCacheValues,
			extra:        requireLocation("https://client/callback?"),
		},
		{
			name:     "authorize redirect (query)",
			typeName: "AuthorizeResult",
			build: func() headerGuardExecutor {
				return authorizeWithMode(wicket.ResponseModesQuery, nil)
			},
			status:       http.StatusFound,
			contentType:  "text/html; charset=utf-8",
			cacheControl: noCacheValues,
			extra:        requireLocation("https://client/callback?"),
		},
		{
			name:     "authorize form_post",
			typeName: "AuthorizeResult",
			build: func() headerGuardExecutor {
				return authorizeWithMode(wicket.ResponseModesFormPost, nil)
			},
			status:       http.StatusOK,
			contentType:  "text/html; charset=utf-8",
			cacheControl: noCacheValues,
			extra: func(a *require.Assertions, header http.Header) {
				a.Contains(header.Get("Content-Security-Policy"), "script-src")
			},
		},
		{
			name:     "bad request",
			typeName: "BadRequestResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewBadRequestResult(errors.New("invalid_request"), "bad")
			},
			status:       http.StatusBadRequest,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "bearer and dpop challenge",
			typeName: "BearerAndDPoPChallengeResult",
			build: func() headerGuardExecutor {
				r := NewBearerAndDPoPChallengeResult(wicket.ProtectedResourceErrorsInvalidToken, "", []string{"ES256"})
				r.Nonce = "nonce-1"
				return r
			},
			status:       http.StatusUnauthorized,
			cacheControl: noCacheValues,
			extra: func(a *require.Assertions, header http.Header) {
				a.Len(header.Values("WWW-Authenticate"), 2)
				a.Equal("nonce-1", header.Get(wicket.DPoPNonceHeaderName))
			},
		},
		{
			// Gap: no cache headers on the check session page (deferred).
			name:     "check session",
			typeName: "CheckSessionResult",
			build: func() headerGuardExecutor {
				return newCheckSessionResultTests().subject
			},
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
		},
		{
			name:     "client authentication error with challenge",
			typeName: "ClientAuthenticationErrorResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewClientAuthenticationErrorResult(`Basic realm="wicket"`)
			},
			status:       http.StatusUnauthorized,
			contentType:  "application/json",
			cacheControl: noCacheValues,
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal(`Basic realm="wicket"`, header.Get("WWW-Authenticate"))
			},
		},
		{
			// Gap: interaction redirects carry no cache headers (deferred).
			name:     "consent page",
			typeName: "ConsentPageResult",
			build: func() headerGuardExecutor {
				request, urls := interaction()
				options := newAuthorizeResultTests().options
				options.UserInteraction.ConsentUrl = "/consent"
				options.UserInteraction.ConsentReturnUrlParameter = "returnUrl"
				return &ConsentPageResult{
					request:                             request,
					options:                             options,
					urls:                                urls,
					authorizationParametersMessageStore: test_common.NewQueryStringAuthorizationParametersMessageStore(),
				}
			},
			status:      http.StatusFound,
			contentType: "text/html; charset=utf-8",
			extra:       requireLocation("https://server/consent"),
		},
		{
			// Gap: interaction redirects carry no cache headers (deferred).
			name:     "custom redirect",
			typeName: "CustomRedirectResult",
			build: func() headerGuardExecutor {
				request, urls := interaction()
				options := newAuthorizeResultTests().options
				options.UserInteraction.CustomRedirectReturnUrlParameter = "returnUrl"
				return &CustomRedirectResult{
					request:                             request,
					redirectTarget:                      "https://external.example/custom",
					options:                             options,
					urls:                                urls,
					authorizationParametersMessageStore: test_common.NewQueryStringAuthorizationParametersMessageStore(),
				}
			},
			status:      http.StatusFound,
			contentType: "text/html; charset=utf-8",
			extra:       requireLocation("https://external.example/custom"),
		},
		{
			name:     "device authorization error",
			typeName: "DeviceAuthorizationErrorResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewDeviceAuthorizationErrorResult(errors.New("invalid_client"))
			},
			status:       http.StatusBadRequest,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "device authorization",
			typeName: "DeviceAuthorizationResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewDeviceAuthorizationResult(&responses_models.DeviceAuthorizationResponse{
					DeviceCode:         "device",
					UserCode:           "user",
					VerificationUri:    "https://server/device",
					DeviceCodeLifetime: 300,
					Interval:           5,
				})
			},
			status:       http.StatusOK,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "discovery document",
			typeName: "DiscoveryDocumentResult",
			build: func() headerGuardExecutor {
				return NewDiscoveryDocumentResult(map[string]any{"issuer": "https://server"}, &maxAge)
			},
			status:       http.StatusOK,
			contentType:  "application/json",
			cacheControl: []string{"max-age=3600"},
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal("Origin", header.Get("Vary"))
			},
		},
		{
			name:     "dpop challenge",
			typeName: "DPoPChallengeResult",
			build: func() headerGuardExecutor {
				r := NewDPoPChallengeResult(wicket.ProtectedResourceErrorsInvalidToken, "", []string{"ES256"})
				r.Nonce = "nonce-2"
				return r
			},
			status:       http.StatusUnauthorized,
			cacheControl: []string{"no-store"},
			extra: func(a *require.Assertions, header http.Header) {
				a.True(strings.HasPrefix(header.Get("WWW-Authenticate"), "DPoP "))
				a.Equal("nonce-2", header.Get(wicket.DPoPNonceHeaderName))
			},
		},
		{
			name:     "end session callback success",
			typeName: "EndSessionCallbackResult",
			build: func() headerGuardExecutor {
				test := newEndSessionCallbackResultTests()
				test.validationResult.FrontChannelLogoutUrls = []string{"http://foo.com", "http://bar.com"}
				return test.subject
			},
			status:       http.StatusOK,
			contentType:  "text/html; charset=utf-8",
			cacheControl: noCacheValues,
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal("no-cache", header.Get("Pragma"))
				// The style-src hash value is pinned by
				// TestEndSessionCallbackStyleBytesGuard.
				a.Len(parseCsp(header.Get("Content-Security-Policy"))["style-src"], 1)
			},
		},
		{
			name:     "end session callback error",
			typeName: "EndSessionCallbackResult",
			build: func() headerGuardExecutor {
				test := newEndSessionCallbackResultTests()
				test.validationResult.Error = errors.New("invalid_request")
				return test.subject
			},
			status:       http.StatusBadRequest,
			cacheControl: noCacheValues,
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal("no-cache", header.Get("Pragma"))
			},
		},
		{
			// Gap: the logout redirect carries no cache headers (deferred).
			name:     "end session",
			typeName: "EndSessionResult",
			build: func() headerGuardExecutor {
				return newEndSessionResultTests().subject
			},
			status:      http.StatusFound,
			contentType: "text/html; charset=utf-8",
			extra:       requireLocation("https://server/logout"),
		},
		{
			name:     "end session with a target",
			typeName: "SubjectEndSessionResult",
			build: func() headerGuardExecutor {
				return NewSubjectEndSessionResult(validEndSessionResult(), LogoutTarget{SubjectId: "bob"})
			},
			status:      http.StatusFound,
			contentType: "text/html; charset=utf-8",
			extra:       requireLocation("https://server/logout?logoutId=handle"),
			scope:       endSessionScope{fixture: newEndSessionResultTests(), store: &keptLogoutStore{}},
		},
		{
			name:     "introspection jwt",
			typeName: "IntrospectionJwtResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewIntrospectionJwtResult("a.b.c")
			},
			status:       http.StatusOK,
			contentType:  wicket.MediaTypesTokenIntrospectionJwt,
			cacheControl: noCacheValues,
		},
		{
			name:     "introspection",
			typeName: "IntrospectionResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewIntrospectionResult(map[string]any{"active": false})
			},
			status:       http.StatusOK,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "json web keys",
			typeName: "JsonWebKeysResult",
			build: func() headerGuardExecutor {
				return NewJsonWebKeysResult([]*models.JsonWebKey{}, &jwksMaxAge)
			},
			status:       http.StatusOK,
			contentType:  "application/json",
			cacheControl: []string{"max-age=60"},
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal("Origin", header.Get("Vary"))
			},
		},
		{
			// Gap: interaction redirects carry no cache headers (deferred).
			name:     "login page",
			typeName: "LoginPageResult",
			build: func() headerGuardExecutor {
				request, urls := interaction()
				options := newAuthorizeResultTests().options
				options.UserInteraction.LoginUrl = "/account/login"
				options.UserInteraction.LoginReturnUrlParameter = "returnUrl"
				return &LoginPageResult{
					request:                             request,
					options:                             options,
					urls:                                urls,
					authorizationParametersMessageStore: test_common.NewQueryStringAuthorizationParametersMessageStore(),
				}
			},
			status:      http.StatusFound,
			contentType: "text/html; charset=utf-8",
			extra:       requireLocation("https://server/account/login"),
		},
		{
			// Gap: no cache headers on the 405 answer (deferred).
			name:     "method not allowed",
			typeName: "MethodNotAllowedResult",
			method:   http.MethodPut,
			build: func() headerGuardExecutor {
				return NewMethodNotAllowedResult(http.MethodGet, http.MethodPost)
			},
			status: http.StatusMethodNotAllowed,
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal("GET, POST", header.Get("Allow"))
			},
		},
		{
			name:     "protected resource error",
			typeName: "ProtectedResourceErrorResult",
			build: func() headerGuardExecutor {
				return NewProtectedResourceErrorResult(wicket.ProtectedResourceErrorsInvalidToken, "")
			},
			status:       http.StatusUnauthorized,
			cacheControl: noCacheValues,
			extra: func(a *require.Assertions, header http.Header) {
				a.Equal(`Bearer realm="wicket", error="invalid_token"`, header.Get("WWW-Authenticate"))
				a.Equal("no-cache", header.Get("Pragma"))
			},
		},
		{
			// Gap: no cache headers on the check session page (deferred).
			name:     "session iframe",
			typeName: "SessionIframeResult",
			build: func() headerGuardExecutor {
				return NewSessionIframeResult(newSessionIframeOptions())
			},
			status:      http.StatusOK,
			contentType: "text/html; charset=utf-8",
			extra: func(a *require.Assertions, header http.Header) {
				a.Len(parseCsp(header.Get("Content-Security-Policy"))["script-src"], 1)
			},
		},
		{
			// Gap: no cache headers on the bare status answer (deferred).
			name:     "status code",
			typeName: "StatusCodeResult",
			build: func() headerGuardExecutor {
				return NewStatusCodeResult(http.StatusBadRequest)
			},
			status: http.StatusBadRequest,
		},
		{
			name:     "token error",
			typeName: "TokenErrorResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewTokenErrorResult(responses_models.NewTokenErrorResponse())
			},
			status:       http.StatusBadRequest,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "token",
			typeName: "TokenResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewTokenResult(&responses_models.TokenResponse{AccessToken: "at", AccessTokenLifetime: 3600})
			},
			status:       http.StatusOK,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "token revocation error",
			typeName: "TokenRevocationErrorResult",
			method:   http.MethodPost,
			build: func() headerGuardExecutor {
				return NewTokenRevocationErrorResult(errors.New("unsupported_token_type"))
			},
			status:       http.StatusBadRequest,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
		{
			name:     "user info",
			typeName: "UserInfoResult",
			build: func() headerGuardExecutor {
				return NewUserInfoResult(map[string]any{"sub": "alice"})
			},
			status:       http.StatusOK,
			contentType:  "application/json",
			cacheControl: noCacheValues,
		},
	}
}

// TestResultHeaderOrderGuard executes every result type behind a real HTTP
// server and checks that the headers it sets reach the wire: a header set
// after the status code was written stays in w.Header() but is never sent.
func TestResultHeaderOrderGuard(t *testing.T) {
	for _, row := range headerGuardRows() {
		t.Run(row.name, func(t *testing.T) {
			a := require.New(t)

			var attempted http.Header
			var execErr error
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request := withEmptyScope(r)
				if row.scope != nil {
					request = r.WithContext(hosting.ContextWithScope(r.Context(), row.scope))
				}
				execErr = row.build().Execute(w, request)
				attempted = w.Header().Clone()
			}))
			defer server.Close()

			client := server.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}

			method := row.method
			if method == "" {
				method = http.MethodGet
			}
			request, err := http.NewRequest(method, server.URL+"/", nil)
			a.NoError(err)
			response, err := client.Do(request)
			a.NoError(err)
			_, _ = io.Copy(io.Discard, response.Body)
			a.NoError(response.Body.Close())

			a.NoError(execErr)
			a.NotNil(attempted)

			a.Equal(row.status, response.StatusCode)
			a.Equal(row.contentType, response.Header.Get("Content-Type"))
			a.Equal(row.cacheControl, response.Header.Values("Cache-Control"))

			for key, values := range attempted {
				if key == "Date" || key == "Content-Length" {
					continue
				}
				// A field value cannot carry leading or trailing white space on
				// the wire (RFC 9110 §5.5), so compare the values as sent.
				sent := make([]string, len(values))
				for i, value := range values {
					sent[i] = strings.Trim(value, " \t")
				}
				a.Equalf(sent, response.Header.Values(key),
					"header %s set by the result did not reach the wire as set (set after the status code?)", key)
			}

			if row.extra != nil {
				row.extra(a, response.Header)
			}
		})
	}
}

// TestResultHeaderOrderGuardCoversEveryResult fails when a result type of the
// package (a type with Execute(http.ResponseWriter, *http.Request) error) has
// no row in the header order guard.
func TestResultHeaderOrderGuardCoversEveryResult(t *testing.T) {
	a := require.New(t)

	entries, err := os.ReadDir(".")
	a.NoError(err)

	fset := token.NewFileSet()
	declared := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		a.NoError(err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "Execute" || !isResultExecute(fn.Type) {
				continue
			}
			if typeName := receiverTypeName(fn.Recv.List[0].Type); typeName != "" {
				declared[typeName] = true
			}
		}
	}
	a.NotEmpty(declared)

	covered := map[string]bool{}
	var unknown []string
	for _, row := range headerGuardRows() {
		covered[row.typeName] = true
		if !declared[row.typeName] {
			unknown = append(unknown, row.name+" ("+row.typeName+")")
		}
		a.Equalf(row.typeName, reflect.TypeOf(row.build()).Elem().Name(),
			"row %q builds a different result type than its typeName", row.name)
	}
	a.Emptyf(unknown, "header order guard rows naming no result type of the package: %s", strings.Join(unknown, ", "))

	var missing []string
	for typeName := range declared {
		if !covered[typeName] {
			missing = append(missing, typeName)
		}
	}
	sort.Strings(missing)
	a.Emptyf(missing, "result types without a header order guard row: %s", strings.Join(missing, ", "))
}

func receiverTypeName(expr ast.Expr) string {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

// isResultExecute reports whether the signature is
// (http.ResponseWriter, *http.Request) error.
func isResultExecute(ft *ast.FuncType) bool {
	var params []ast.Expr
	for _, field := range ft.Params.List {
		n := len(field.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			params = append(params, field.Type)
		}
	}
	if len(params) != 2 || ft.Results == nil || len(ft.Results.List) != 1 {
		return false
	}
	if result, ok := ft.Results.List[0].Type.(*ast.Ident); !ok || result.Name != "error" || len(ft.Results.List[0].Names) > 1 {
		return false
	}
	if !isSelector(params[0], "http", "ResponseWriter") {
		return false
	}
	star, ok := params[1].(*ast.StarExpr)
	return ok && isSelector(star.X, "http", "Request")
}

func isSelector(expr ast.Expr, pkg string, name string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	return ok && ident.Name == pkg && sel.Sel.Name == name
}
