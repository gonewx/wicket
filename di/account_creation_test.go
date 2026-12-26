// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"math/bits"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/clientcert"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/responses"
	responses_impl "github.com/gonewx/wicket/responses/impl"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func TestSetAccountCreationUrl(t *testing.T) {
	t.Parallel()

	accepted := map[string]string{
		"local path":            "/account/create",
		"application path":      "~/account/create",
		"https":                 "https://accounts.example/create?from=wicket",
		"http":                  "http://localhost:5000/create",
		"upper case scheme":     "HTTPS://accounts.example/create",
		"surrounding white":     "  /account/create\t",
		"local path with query": "/account/create?step=1",
	}
	for name, value := range accepted {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := NewServerConfig()
			cfg.SetAccountCreationUrl(value)
			if got := cfg.AccountCreationUrl(); got != strings.TrimSpace(value) {
				t.Fatalf("AccountCreationUrl() = %q", got)
			}
		})
	}

	rejected := map[string]string{
		"empty":                   "",
		"white space":             "  \t",
		"other scheme":            "ftp://x",
		"no host":                 "https:///create",
		"relative":                "account/create",
		"scheme only":             "https:",
		"javascript scheme":       "javascript:alert(1)",
		"protocol relative":       "//accounts.example/create",
		"backslash":               "/\\accounts.example/create",
		"tilde protocol relative": "~//accounts.example/create",
		"control char":            "/account\tcreate",
	}
	for name, value := range rejected {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			text := panicText(t, func() { NewServerConfig().SetAccountCreationUrl(value) })
			if !strings.Contains(text, "SetAccountCreationUrl") {
				t.Fatalf("panic text %q", text)
			}
		})
	}

	t.Run("last call wins", func(t *testing.T) {
		t.Parallel()
		cfg := NewServerConfig()
		cfg.SetAccountCreationUrl("/first")
		cfg.SetAccountCreationUrl("https://accounts.example/second")
		if got := cfg.AccountCreationUrl(); got != "https://accounts.example/second" {
			t.Fatalf("AccountCreationUrl() = %q", got)
		}
	})
	t.Run("not declared", func(t *testing.T) {
		t.Parallel()
		if NewServerConfig().AccountCreationUrl() != "" {
			t.Fatal("declared without a call")
		}
		var nilConfig *ServerConfig
		if nilConfig.AccountCreationUrl() != "" {
			t.Fatal("a nil configuration reports a declaration")
		}
	})
}

func TestSetAccountCreationUrlPanicsAfterFreeze(t *testing.T) {
	_, cfg := newAssertionRoot(t)
	cfg.Freeze()
	text := panicText(t, func() { cfg.SetAccountCreationUrl("/account/create") })
	if !strings.Contains(text, "SetAccountCreationUrl") || !strings.Contains(text, "after Freeze") {
		t.Fatalf("panic text %q", text)
	}
}

// accountCreationRoot builds a container with one client allowed to request
// openid with the authorization code flow.
func accountCreationRoot(t *testing.T, declare func(*ServerConfig)) *Root {
	t.Helper()
	root, cfg := newAssertionRoot(t)
	client := storage_models.NewClient()
	client.ClientId = "client"
	client.RequirePkce = false
	client.RedirectUris = []string{"https://client.example/callback"}
	client.AllowedScopes = []string{"openid"}
	if err := client.SetAllowedGrantTypes([]string{wicket.GrantTypeAuthorizationCode}); err != nil {
		t.Fatalf("grant types: %v", err)
	}
	cfg.SetClients([]*storage_models.Client{client})
	cfg.SetIdentityScopes([]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(&tokens.SigningCredentials{Key: key, Algorithm: "ES256", Kid: "key"})})
	cfg.SetValidationKeysStores([]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{{Key: key.Public(), SigningAlgorithm: "ES256", KeyId: "key"}})})
	if declare != nil {
		declare(cfg)
	}
	cfg.Freeze()
	return root
}

// createPromptDecorator returns the create prompt decorator within validator,
// which the request_uri error and the login evidence decorators wrap.
func createPromptDecorator(t *testing.T, validator validators.AuthorizeRequestValidator) *validators_impl.AuthorizePromptCreateValidator {
	t.Helper()
	outermost, ok := validator.(*validators_impl.AuthorizeRequestUriErrorValidator)
	if !ok {
		t.Fatalf("authorize request validator is %T, want the request_uri error decorator", validator)
	}
	outer, ok := outermost.Inner().(*validators_impl.AuthorizeLoginEvidenceValidator)
	if !ok {
		t.Fatalf("request_uri error decorator wraps %T, want the login evidence decorator", outermost.Inner())
	}
	decorator, ok := outer.Inner().(*validators_impl.AuthorizePromptCreateValidator)
	if !ok {
		t.Fatalf("login evidence decorator wraps %T, want the create prompt decorator", outer.Inner())
	}
	return decorator
}

func createPromptValues() url.Values {
	return url.Values{
		wicket.AuthorizeRequestClientId:     {"client"},
		wicket.AuthorizeRequestRedirectUri:  {"https://client.example/callback"},
		wicket.AuthorizeRequestResponseType: {wicket.ResponseTypesCode},
		wicket.AuthorizeRequestScope:        {"openid"},
		wicket.AuthorizeRequestPrompt:       {wicket.PromptModesCreate},
	}
}

func TestAuthorizeAssemblyWithoutAccountCreationRefusesCreate(t *testing.T) {
	root := accountCreationRoot(t, nil)

	validator := godi.GetRequired[validators.AuthorizeRequestValidator](root)
	decorator := createPromptDecorator(t, validator)
	if _, ok := decorator.Inner().(*validators_impl.AuthorizeRequestValidator); !ok || decorator.AccountCreation() {
		t.Fatalf("decorator wraps %T, account creation %v", decorator.Inner(), decorator.AccountCreation())
	}

	result := validator.Validate(context.Background(), createPromptValues(), claims.NewClaimsPrincipal(), validators.AuthorizeRequestPhaseEntry)
	if !errors.Is(result.Error, wicket.AuthorizeErrorsInvalidRequest) || result.Description != "prompt value create is not supported" {
		t.Fatalf("result = %v %q, want invalid_request", result.Error, result.Description)
	}

	values := createPromptValues()
	values.Set(wicket.AuthorizeRequestPrompt, wicket.PromptModesLogin)
	if result := validator.Validate(context.Background(), values, claims.NewClaimsPrincipal(), validators.AuthorizeRequestPhaseEntry); result.Error != nil {
		t.Fatalf("a request without create failed: %v %q", result.Error, result.Description)
	}
}

func TestAuthorizeAssemblyWithAccountCreationRedirects(t *testing.T) {
	root := accountCreationRoot(t, func(cfg *ServerConfig) { cfg.SetAccountCreationUrl("/account/create") })

	result := godi.GetRequired[validators.AuthorizeRequestValidator](root).Validate(context.Background(), createPromptValues(), claims.NewClaimsPrincipal(), validators.AuthorizeRequestPhaseEntry)
	if result.Error != nil {
		t.Fatalf("validate: %v %q", result.Error, result.Description)
	}
	request := result.ValidatedRequest
	if len(request.PromptModes) != 1 || request.PromptModes[0] != wicket.PromptModesCreate {
		t.Fatalf("PromptModes = %v", request.PromptModes)
	}

	generator := godi.GetRequired[responses.AuthorizeInteractionResponseGenerator](root)
	interaction := generator.Handle(context.Background(), request, nil)
	if interaction.RedirectUrl != "/account/create" {
		t.Fatalf("interaction = %+v, want the account creation redirect", interaction)
	}
	if got := request.Raw.Get(wicket.SuppressedPrompt); got != wicket.PromptModesCreate {
		t.Fatalf("suppressed_prompt = %q", got)
	}
}

func TestAuthorizeAssemblyWithoutAccountCreationIgnoresCreateInTheGenerator(t *testing.T) {
	root := accountCreationRoot(t, nil)

	request := validators_models.NewValidatedAuthorizeRequest()
	request.Raw = url.Values{}
	request.PromptModes = []string{wicket.PromptModesCreate}
	request.Subject = claims.NewClaimsPrincipal()
	interaction := godi.GetRequired[responses.AuthorizeInteractionResponseGenerator](root).Handle(context.Background(), request, nil)
	if interaction.IsRedirect() || !interaction.IsLogin {
		t.Fatalf("interaction = %+v, want the login page", interaction)
	}
}

// The account creation assembly re-registers the authorize request validator
// and the interaction response generator after the core registrations, so the
// constructions in account_creation.go replace the core factories of
// dsl_pluggable_services.go and dsl_core.go at run time. The two guards below
// fail when a setter the core factory calls is missing from the replacement.

// accountCreationFactorySetterWhitelist names the setters only the account
// creation constructions call.
var accountCreationFactorySetterWhitelist = []string{"ServeAccountCreation", "RequireRequestedAcr", "RecordLoginEntry"}

// factorySetterCalls lists the method calls on the variable a factory body
// builds with a New... constructor, each as "<condition> => <method>" where
// the condition is the text of the outermost enclosing if statement (init and
// condition), or "" for a call in any other top-level statement. Conditions
// are compared by their exact printed text, so an equivalent rewrite fails on
// purpose. Only the outermost if is recorded: calls in its else branches and
// nested conditions share it. A body that returns the constructor call
// directly yields no calls; any other shape fails the test.
func factorySetterCalls(t *testing.T, fset *token.FileSet, body *ast.BlockStmt) []string {
	t.Helper()
	printNode := func(node ast.Node) string {
		var buf bytes.Buffer
		if err := printer.Fprint(&buf, fset, node); err != nil {
			t.Fatalf("print: %v", err)
		}
		return buf.String()
	}
	variable := ""
	isConstructorCall := func(expr ast.Expr) bool {
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			return false
		}
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			return strings.HasPrefix(fun.Sel.Name, "New")
		case *ast.Ident:
			return strings.HasPrefix(fun.Name, "New")
		}
		return false
	}
	directReturn := false
	for _, stmt := range body.List {
		if assign, ok := stmt.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 && isConstructorCall(assign.Rhs[0]) {
			if ident, ok := assign.Lhs[0].(*ast.Ident); ok {
				variable = ident.Name
				break
			}
		}
		if ret, ok := stmt.(*ast.ReturnStmt); ok && len(ret.Results) == 1 && isConstructorCall(ret.Results[0]) {
			directReturn = true
			break
		}
	}
	if variable == "" {
		if !directReturn {
			t.Fatalf("factory body neither assigns a New... constructor call to a variable nor returns one directly; the extraction cannot follow it:\n%s", printNode(body))
		}
		return nil
	}
	var calls []string
	collect := func(node ast.Node, condition string) {
		ast.Inspect(node, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Name == variable {
				calls = append(calls, condition+" => "+selector.Sel.Name)
			}
			return true
		})
	}
	for _, stmt := range body.List {
		switch stmt := stmt.(type) {
		case *ast.IfStmt:
			condition := printNode(stmt.Cond)
			if stmt.Init != nil {
				condition = printNode(stmt.Init) + "; " + condition
			}
			collect(stmt, condition)
		default:
			collect(stmt, "")
		}
	}
	slices.Sort(calls)
	return calls
}

// coreFactoryBody finds the body of the factory closure registered with
// godi.AddTransientFactory[serviceType] in file.
func coreFactoryBody(t *testing.T, fset *token.FileSet, file, serviceType string) *ast.BlockStmt {
	t.Helper()
	parsed, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	var bodies []*ast.BlockStmt
	ast.Inspect(parsed, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		index, ok := call.Fun.(*ast.IndexExpr)
		if !ok {
			return true
		}
		selector, ok := index.X.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "AddTransientFactory" {
			return true
		}
		if pkg, ok := selector.X.(*ast.Ident); !ok || pkg.Name != "godi" {
			return true
		}
		var buf bytes.Buffer
		_ = printer.Fprint(&buf, fset, index.Index)
		if buf.String() != serviceType {
			return true
		}
		if closure, ok := call.Args[1].(*ast.FuncLit); ok {
			bodies = append(bodies, closure.Body)
		}
		return true
	})
	if len(bodies) != 1 {
		t.Fatalf("%s: found %d godi.AddTransientFactory[%s] closures, want 1", file, len(bodies), serviceType)
	}
	return bodies[0]
}

// accountCreationFunctionBody finds the body of the function name in file.
func accountCreationFunctionBody(t *testing.T, fset *token.FileSet, file, name string) *ast.BlockStmt {
	t.Helper()
	parsed, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	for _, decl := range parsed.Decls {
		if function, ok := decl.(*ast.FuncDecl); ok && function.Recv == nil && function.Name.Name == name && function.Body != nil {
			return function.Body
		}
	}
	t.Fatalf("%s: function %s not found", file, name)
	return nil
}

// TestAccountCreationFactorySettersMatchCoreSource compares the setter calls
// of the core factories with those of the account creation constructions
// that replace them. Every gated core call must be repeated with the same
// condition text; the account creation constructions may add only the
// whitelisted setters.
func TestAccountCreationFactorySettersMatchCoreSource(t *testing.T) {
	cases := []struct {
		name        string
		coreFile    string
		serviceType string
		function    string
		nonEmpty    bool
		// replacementNonEmpty requires calls in the account creation
		// construction even where the core factory has none.
		replacementNonEmpty bool
	}{
		{
			name:                "authorize request validator",
			coreFile:            "dsl_pluggable_services.go",
			serviceType:         "validators.AuthorizeRequestValidator",
			function:            "authorizeRequestValidatorFromProvider",
			nonEmpty:            true,
			replacementNonEmpty: true,
		},
		{
			name:        "authorize interaction response generator",
			coreFile:    "dsl_core.go",
			serviceType: "responses.AuthorizeInteractionResponseGenerator",
			function:    "authorizeInteractionResponseGeneratorFromProvider",
			// It always calls the two whitelisted setters.
			replacementNonEmpty: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			core := factorySetterCalls(t, fset, coreFactoryBody(t, fset, tc.coreFile, tc.serviceType))
			replacement := factorySetterCalls(t, fset, accountCreationFunctionBody(t, fset, "account_creation.go", tc.function))
			if tc.nonEmpty && len(core) == 0 {
				t.Fatalf("no setter calls extracted from the core factory in %s; the extraction no longer finds them", tc.coreFile)
			}
			if tc.replacementNonEmpty && len(replacement) == 0 {
				t.Fatalf("no setter calls extracted from %s", tc.function)
			}
			for _, call := range core {
				if !slices.Contains(replacement, call) {
					t.Errorf("%s misses the core factory call %q of %s", tc.function, call, tc.coreFile)
				}
			}
			for _, call := range replacement {
				if slices.Contains(core, call) {
					continue
				}
				method := call[strings.LastIndex(call, " => ")+len(" => "):]
				if !slices.Contains(accountCreationFactorySetterWhitelist, method) {
					t.Errorf("%s calls %q, which the core factory of %s does not and the whitelist does not name", tc.function, call, tc.coreFile)
				}
			}
		})
	}
}

// configurationFingerprint describes every field of the struct value points
// to: the value of a boolean, string or number, whether a pointer, interface,
// function, map, slice or channel is nil, and the kind of anything else.
// Pointer, interface and function fields are thus compared only by nil-ness,
// and struct fields only by kind.
func configurationFingerprint(t *testing.T, value any) map[string]string {
	t.Helper()
	v := reflect.ValueOf(value)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		t.Fatalf("fingerprint of %T, want a non-nil struct pointer", value)
	}
	v = v.Elem()
	fingerprint := make(map[string]string, v.NumField())
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		var text string
		switch field.Kind() {
		case reflect.Bool:
			text = fmt.Sprint(field.Bool())
		case reflect.String:
			text = fmt.Sprintf("%q", field.String())
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			text = fmt.Sprint(field.Int())
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			text = fmt.Sprint(field.Uint())
		case reflect.Float32, reflect.Float64:
			text = fmt.Sprint(field.Float())
		case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
			text = fmt.Sprintf("nil=%v", field.IsNil())
		default:
			text = field.Kind().String()
		}
		fingerprint[v.Type().Field(i).Name] = text
	}
	return fingerprint
}

// accountCreationFactorySwitches are the ServerConfig switches the runtime
// guard combines.
var accountCreationFactorySwitches = []struct {
	name    string
	declare func(*ServerConfig)
}{
	{"pushed authorization", func(cfg *ServerConfig) {
		cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
		cfg.SetPushedAuthorizationDataProtectionProvider(flippingProtector{})
		cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
	}},
	{"dpop", func(cfg *ServerConfig) {
		cfg.SetReplayRegistry(replay.NewMemoryRegistry())
		cfg.EnableDPoP(dpop.Options{})
	}},
	// No factory gates on mutual TLS today; the switch catches future gating.
	{"mutual tls", func(cfg *ServerConfig) { cfg.EnableClientCertificateAuthentication(clientcert.Options{}) }},
	{"account creation", func(cfg *ServerConfig) { cfg.SetAccountCreationUrl("/account/create") }},
	{"requested acr", func(cfg *ServerConfig) { cfg.RequireRequestedAcr() }},
}

const (
	accountCreationSwitchPushed = 1 << iota
	accountCreationSwitchDPoP
	accountCreationSwitchMutualTls
	accountCreationSwitchAccountCreation
	accountCreationSwitchRequestedAcr
)

// TestAccountCreationFactoryFingerprintsMatchCore builds the core and the
// account creation constructions under every combination of the switches and
// compares the observable configuration of what they build. The account
// creation fields of the generator must follow the configuration in the
// account creation construction and stay unset in the core one.
func TestAccountCreationFactoryFingerprintsMatchCore(t *testing.T) {
	for bit, want := range map[int]string{
		accountCreationSwitchPushed:          "pushed authorization",
		accountCreationSwitchDPoP:            "dpop",
		accountCreationSwitchMutualTls:       "mutual tls",
		accountCreationSwitchAccountCreation: "account creation",
		accountCreationSwitchRequestedAcr:    "requested acr",
	} {
		i := bits.TrailingZeros(uint(bit))
		if i >= len(accountCreationFactorySwitches) || accountCreationFactorySwitches[i].name != want {
			t.Fatalf("switch bit %d does not name %q; keep the accountCreationSwitch constants in the order of accountCreationFactorySwitches", i, want)
		}
	}
	cells := 1 << len(accountCreationFactorySwitches)
	coreValidators := make([]map[string]string, cells)
	for cell := 0; cell < cells; cell++ {
		var names []string
		for i, s := range accountCreationFactorySwitches {
			if cell&(1<<i) != 0 {
				names = append(names, s.name)
			}
		}
		name := strings.Join(names, "+")
		if name == "" {
			name = "none"
		}
		t.Run(name, func(t *testing.T) {
			root := accountCreationRoot(t, func(cfg *ServerConfig) {
				for i, s := range accountCreationFactorySwitches {
					if cell&(1<<i) != 0 {
						s.declare(cfg)
					}
				}
			})
			accountCreation := cell&accountCreationSwitchAccountCreation != 0
			requestedAcr := cell&accountCreationSwitchRequestedAcr != 0

			// The core factory is registered first, its replacement second;
			// GetRequired would return the replacement.
			validatorRegistrations := godi.GetServices[validators.AuthorizeRequestValidator](root)
			if len(validatorRegistrations) != 2 {
				t.Fatalf("%d authorize request validator registrations, want the core one and its replacement", len(validatorRegistrations))
			}
			coreValidator, ok := validatorRegistrations[0].(*validators_impl.AuthorizeRequestValidator)
			if !ok {
				t.Fatalf("core validator is %T, want *AuthorizeRequestValidator", validatorRegistrations[0])
			}
			replacement := authorizeRequestValidatorFromProvider(root)
			decorator := createPromptDecorator(t, replacement)
			if decorator.AccountCreation() != accountCreation {
				t.Fatalf("decorator AccountCreation() = %v, want %v", decorator.AccountCreation(), accountCreation)
			}
			inner, ok := decorator.Inner().(*validators_impl.AuthorizeRequestValidator)
			if !ok {
				t.Fatalf("decorator wraps %T, want *AuthorizeRequestValidator", decorator.Inner())
			}
			coreFingerprint := configurationFingerprint(t, coreValidator)
			if got := configurationFingerprint(t, inner); !reflect.DeepEqual(got, coreFingerprint) {
				t.Errorf("validator fingerprint differs from the core factory:\n account creation %v\n core %v", got, coreFingerprint)
			}
			coreValidators[cell] = coreFingerprint

			generatorRegistrations := godi.GetServices[responses.AuthorizeInteractionResponseGenerator](root)
			if len(generatorRegistrations) != 2 {
				t.Fatalf("%d authorize interaction response generator registrations, want the core one and its replacement", len(generatorRegistrations))
			}
			coreGenerator, ok := generatorRegistrations[0].(*responses_impl.AuthorizeInteractionResponseGenerator)
			if !ok {
				t.Fatalf("core generator is %T", generatorRegistrations[0])
			}
			generator, ok := authorizeInteractionResponseGeneratorFromProvider(root).(*responses_impl.AuthorizeInteractionResponseGenerator)
			if !ok {
				t.Fatalf("account creation generator is %T", authorizeInteractionResponseGeneratorFromProvider(root))
			}
			coreGeneratorFingerprint := configurationFingerprint(t, coreGenerator)
			generatorFingerprint := configurationFingerprint(t, generator)
			whitelisted := map[string][2]string{
				"accountCreationUrl":   {`""`, `""`},
				"requestedAcrRequired": {"false", "false"},
				"receipts":             {"nil=true", "nil=false"},
			}
			if accountCreation {
				whitelisted["accountCreationUrl"] = [2]string{`""`, `"/account/create"`}
			}
			if requestedAcr {
				whitelisted["requestedAcrRequired"] = [2]string{"false", "true"}
			}
			for field, want := range whitelisted {
				if _, ok := coreGeneratorFingerprint[field]; !ok {
					t.Fatalf("generator has no field %s; update the whitelist", field)
				}
				if coreGeneratorFingerprint[field] != want[0] || generatorFingerprint[field] != want[1] {
					t.Errorf("generator %s: core %s, account creation %s, want %s and %s", field, coreGeneratorFingerprint[field], generatorFingerprint[field], want[0], want[1])
				}
				delete(coreGeneratorFingerprint, field)
				delete(generatorFingerprint, field)
			}
			if !reflect.DeepEqual(generatorFingerprint, coreGeneratorFingerprint) {
				t.Errorf("generator fingerprint differs from the core factory:\n account creation %v\n core %v", generatorFingerprint, coreGeneratorFingerprint)
			}
		})
	}

	// The fingerprint must tell the gated setters apart, or the comparison
	// above proves nothing.
	for _, toggle := range []struct {
		name string
		bit  int
	}{{"pushed authorization", accountCreationSwitchPushed}, {"dpop", accountCreationSwitchDPoP}} {
		if coreValidators[0] == nil || coreValidators[toggle.bit] == nil {
			// A -run filter skipped the cells this check compares.
			continue
		}
		if reflect.DeepEqual(coreValidators[0], coreValidators[toggle.bit]) {
			t.Errorf("enabling %s leaves the core validator fingerprint unchanged", toggle.name)
		}
	}
}
