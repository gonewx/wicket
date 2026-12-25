// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	responses_impl "github.com/gonewx/wicket/responses/impl"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/test/storeerrecho"
	"github.com/gonewx/wicket/tokens"
	validators_models "github.com/gonewx/wicket/validators/models"
)

const (
	isolatedApi      = "https://api.example/isolated"
	otherIsolatedApi = "https://api.example/other-isolated"
	openApi          = "https://api.example/open"
	thirdApi         = "https://api.example/third"

	refusedIntrospectionMessage  = "Introspection refused: the token is not issued for the API resource that asks"
	uncheckedIntrospectionNotice = "Introspection does not check whether the token audience names isolated API resources: call SetAudienceResourceStore"
)

func audienceApi(name string, isolated bool) *storage_models.ApiResource {
	api := storage_models.NewApiResource()
	api.Name = name
	api.RequireResourceGap = isolated
	api.Scopes = []string{"mix"}
	return api
}

// audienceClaims are the claims of a token with the scope mix and one aud
// claim per value.
func audienceClaims(audience ...any) []*claims.Claim {
	list := []*claims.Claim{
		claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("alice")),
		claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesClientId), claims.WithClaimValue("client-1")),
		claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesScope), claims.WithClaimValue("mix")),
	}
	for _, value := range audience {
		list = append(list, claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesAudience), claims.WithClaimValue(value)))
	}
	return list
}

// namedResources is a resource store that answers FindApiResourcesByName with
// fixed records, whatever is asked for, and notes the names of each call.
type namedResources struct {
	storage.ResourceStore
	records []*storage_models.ApiResource
	mu      sync.Mutex
	asked   [][]string
}

func (s *namedResources) FindApiResourcesByName(_ context.Context, names []string) ([]*storage_models.ApiResource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, slices.Clone(names))
	return s.records, nil
}

func registeredResources() *namedResources {
	return &namedResources{records: []*storage_models.ApiResource{
		audienceApi(isolatedApi, true), audienceApi(otherIsolatedApi, true), audienceApi(openApi, false), audienceApi(thirdApi, false),
	}}
}

// recordingIntrospectionGenerator is the default response generator, which
// notes the last result it was given.
type recordingIntrospectionGenerator struct {
	mu   sync.Mutex
	last *validators_models.IntrospectionRequestValidationResult
}

func (g *recordingIntrospectionGenerator) Handle(ctx context.Context, result *validators_models.IntrospectionRequestValidationResult) map[string]any {
	g.mu.Lock()
	g.last = result
	g.mu.Unlock()
	return responses_impl.NewIntrospectionResponseGenerator(quietLogger()).Handle(ctx, result)
}

// lockedLog is a log that concurrent requests can write.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// records returns the attributes, message and level of every record.
func (l *lockedLog) records(t *testing.T) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(l.buf.String()), "\n") {
		if line == "" {
			continue
		}
		record := map[string]any{}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log record %q: %v", line, err)
		}
		delete(record, slog.TimeKey)
		out = append(out, record)
	}
	return out
}

func refusalRecord(api string) map[string]any {
	return map[string]any{"level": "WARN", "msg": refusedIntrospectionMessage, "api": api}
}

func uncheckedRecord() map[string]any {
	return map[string]any{"level": "WARN", "msg": uncheckedIntrospectionNotice}
}

func requireRecords(t *testing.T, logs *lockedLog, want ...map[string]any) {
	t.Helper()
	if got := logs.records(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("log records = %v, want %v", got, want)
	}
}

// audienceCase is a handler for one caller; validated is what its request
// validator answers.
type audienceCase struct {
	caller    *storage_models.ApiResource
	validated *validators_models.IntrospectionRequestValidationResult
	generator *recordingIntrospectionGenerator
	logs      *lockedLog
	handler   *IntrospectionHandler
}

// newAudienceCase builds a handler without a resource store.
func newAudienceCase(caller *storage_models.ApiResource, tokenClaims []*claims.Claim) *audienceCase {
	c := &audienceCase{caller: caller, generator: &recordingIntrospectionGenerator{}, logs: &lockedLog{}}
	c.build(tokenClaims, slog.New(slog.NewJSONHandler(c.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return c
}

func (c *audienceCase) build(tokenClaims []*claims.Claim, logger *slog.Logger) {
	authenticated := validators_models.NewApiSecretValidationResult()
	authenticated.Resource = c.caller
	c.validated = validators_models.NewIntrospectionRequestValidationResult()
	c.validated.IsActive = true
	c.validated.Token = "token-value"
	c.validated.Api = c.caller
	c.validated.Parameters = url.Values{"token": {"token-value"}}
	c.validated.Claims = tokenClaims
	c.handler = NewIntrospectionHandlerWithOptions(
		&fakeApiSecretValidator{result: authenticated},
		&fakeIntrospectionRequestValidator{result: c.validated},
		c.generator,
		config_options.NewWicketOptions(),
		logger,
	)
}

func (c *audienceCase) process(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	if err := c.handler.Process(recorder, newIntrospectionForm("token=token-value")); err != nil {
		t.Fatalf("Process: %v", err)
	}
	return recorder
}

func (c *audienceCase) requireActive(t *testing.T, want bool) {
	t.Helper()
	recorder := c.process(t)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d", recorder.Code)
	}
	body := strings.TrimSpace(recorder.Body.String())
	if !want && body != `{"active":false}` {
		t.Fatalf("body = %s, want an inactive token", body)
	}
	if want && !strings.Contains(body, `"active":true`) {
		t.Fatalf("body = %s, want an active token", body)
	}
}

func TestIntrospectionReadsEveryAudienceShape(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		claims []*claims.Claim
		// isolated and open are the answers to an isolated API resource and
		// to one that is not, both named by some of the audiences.
		isolated, open bool
		asked          []string
	}{
		"string":                     {claims: audienceClaims(isolatedApi), isolated: true, asked: []string{isolatedApi}},
		"string list":                {claims: audienceClaims([]string{"x", isolatedApi}), isolated: true, asked: []string{"x", isolatedApi}},
		"any list":                   {claims: audienceClaims([]any{"x", isolatedApi}), isolated: true, asked: []string{"x", isolatedApi}},
		"any list with other values": {claims: audienceClaims([]any{7, nil, isolatedApi, true, []any{openApi}}), isolated: true, asked: []string{isolatedApi}},
		"several claims":             {claims: audienceClaims("x", isolatedApi, []any{openApi}), isolated: true, open: true},
		"number":                     {claims: audienceClaims(42), open: true},
		"nil":                        {claims: audienceClaims(nil), open: true},
		"object":                     {claims: audienceClaims(map[string]any{"aud": isolatedApi}), open: true},
		"nil claim":                  {claims: append([]*claims.Claim{nil}, audienceClaims()...), open: true},
		"nil claim before a name":    {claims: append([]*claims.Claim{nil}, audienceClaims(openApi)...), open: true},
		"empty strings":              {claims: audienceClaims("", []string{""}, []any{""}), open: true},
		"repeated and empty":         {claims: audienceClaims("x", "", "x", []any{isolatedApi, "x"}, isolatedApi), isolated: true, asked: []string{"x", isolatedApi}},
		"no audience":                {claims: audienceClaims(), open: true},
		"other case":                 {claims: audienceClaims(strings.ToUpper(isolatedApi)), open: true, asked: []string{strings.ToUpper(isolatedApi)}},
		"trailing slash":             {claims: audienceClaims(isolatedApi + "/"), open: true, asked: []string{isolatedApi + "/"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The default generator reads every claim, so a nil one reaches
			// only the audience check here.
			for _, caller := range []struct {
				api    *storage_models.ApiResource
				want   bool
				lookup []string
			}{
				{audienceApi(isolatedApi, true), tc.isolated, nil},
				{audienceApi(openApi, false), tc.open, tc.asked},
			} {
				resources := registeredResources()
				c := newAudienceCase(caller.api, tc.claims)
				c.handler.SetAudienceResourceStore(resources)
				got, err := c.handler.audienceAllows(t.Context(), caller.api, tc.claims)
				if err != nil || got != caller.want {
					t.Fatalf("audienceAllows(%s) = %v, %v, want %v", caller.api.Name, got, err, caller.want)
				}
				var want [][]string
				if caller.lookup != nil {
					want = [][]string{caller.lookup}
				}
				if !reflect.DeepEqual(resources.asked, want) {
					t.Fatalf("lookups for %s = %q, want %q", caller.api.Name, resources.asked, want)
				}
			}
		})
	}
}

func TestIntrospectionIgnoresUnusableResourceRecords(t *testing.T) {
	t.Parallel()
	resources := &namedResources{records: []*storage_models.ApiResource{
		nil,
		{RequireResourceGap: true},
		audienceApi(isolatedApi, true),
		audienceApi(strings.ToUpper(thirdApi), true),
		audienceApi("", true),
	}}
	c := newAudienceCase(audienceApi(openApi, false), audienceClaims(thirdApi, "host"))
	c.handler.SetAudienceResourceStore(resources)
	c.requireActive(t, true)
	requireRecords(t, c.logs)
}

func TestIntrospectionWithoutAudienceResourceStoreWarnsOnce(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*IntrospectionHandler){
		"never called": func(*IntrospectionHandler) {},
		"nil":          func(h *IntrospectionHandler) { h.SetAudienceResourceStore(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newAudienceCase(audienceApi(openApi, false), audienceClaims(isolatedApi))
			configure(c.handler)
			for range 3 {
				c.requireActive(t, true)
			}
			requireRecords(t, c.logs, uncheckedRecord())

			concurrently(t, c)
			requireRecords(t, c.logs, uncheckedRecord())

			// The caller's own isolation needs no store.
			isolated := newAudienceCase(audienceApi(isolatedApi, true), audienceClaims(openApi))
			configure(isolated.handler)
			isolated.requireActive(t, false)
			requireRecords(t, isolated.logs, refusalRecord(isolatedApi))
		})
	}
	t.Run("first requests are concurrent", func(t *testing.T) {
		t.Parallel()
		c := newAudienceCase(audienceApi(openApi, false), audienceClaims(isolatedApi))
		concurrently(t, c)
		requireRecords(t, c.logs, uncheckedRecord())
	})
}

// concurrently sends requests at once, each of which must be answered with an
// active token.
func concurrently(t *testing.T, c *audienceCase) {
	t.Helper()
	var group sync.WaitGroup
	start := make(chan struct{})
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			recorder := httptest.NewRecorder()
			if err := c.handler.Process(recorder, newIntrospectionForm("token=token-value")); err != nil {
				t.Errorf("Process: %v", err)
			}
			if !strings.Contains(recorder.Body.String(), `"active":true`) {
				t.Errorf("body = %s", recorder.Body.String())
			}
		}()
	}
	close(start)
	group.Wait()
}

func TestIntrospectionWithoutAudienceResourceStoreWarnsOnlyWhenItMatters(t *testing.T) {
	t.Parallel()
	isolated, open := audienceApi(isolatedApi, true), audienceApi(openApi, false)
	c := newAudienceCase(open, nil)
	for _, step := range []struct {
		caller   *storage_models.ApiResource
		audience []any
		want     bool
	}{
		{open, []any{openApi, isolatedApi}, true},
		{isolated, []any{isolatedApi}, true},
		{isolated, []any{openApi}, false},
		{isolated, nil, false},
		{open, nil, true},
	} {
		c.handler.apiValidator.(*fakeApiSecretValidator).result.Resource = step.caller
		c.validated.Api = step.caller
		c.validated.Claims = audienceClaims(step.audience...)
		c.requireActive(t, step.want)
	}
	requireRecords(t, c.logs, refusalRecord(isolatedApi), refusalRecord(isolatedApi))

	c.handler.apiValidator.(*fakeApiSecretValidator).result.Resource = open
	c.validated.Api = open
	c.validated.Claims = audienceClaims(isolatedApi)
	c.requireActive(t, true)
	requireRecords(t, c.logs, refusalRecord(isolatedApi), refusalRecord(isolatedApi), uncheckedRecord())
}

func TestIntrospectionWithNilLogger(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		caller    *storage_models.ApiResource
		audience  string
		resources storage.ResourceStore
		want      bool
	}{
		"isolated API resource not named":          {audienceApi(isolatedApi, true), openApi, registeredResources(), false},
		"audience names an isolated API resource":  {audienceApi(openApi, false), isolatedApi, registeredResources(), false},
		"audience is not checked without a store":  {audienceApi(openApi, false), isolatedApi, nil, true},
		"isolated API resource, without the store": {audienceApi(isolatedApi, true), openApi, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := &audienceCase{caller: tc.caller, generator: &recordingIntrospectionGenerator{}}
			c.build(audienceClaims(tc.audience), nil)
			c.handler.SetAudienceResourceStore(tc.resources)
			c.requireActive(t, tc.want)
			c.requireActive(t, tc.want)
		})
	}
}

func TestIntrospectionWithAudienceResourceStoreLogsRefusalsOnly(t *testing.T) {
	t.Parallel()
	c := newAudienceCase(audienceApi(openApi, false), audienceClaims(isolatedApi))
	c.handler.SetAudienceResourceStore(registeredResources())
	c.requireActive(t, false)
	c.requireActive(t, false)
	requireRecords(t, c.logs, refusalRecord(openApi), refusalRecord(openApi))

	c = newAudienceCase(audienceApi(openApi, false), audienceClaims(thirdApi, "host"))
	c.handler.SetAudienceResourceStore(registeredResources())
	c.requireActive(t, true)
	requireRecords(t, c.logs)
}

func TestIntrospectionChecksTheAuthenticatedApiResource(t *testing.T) {
	t.Parallel()
	for name, api := range map[string]*storage_models.ApiResource{"none": nil, "another one": audienceApi(openApi, false)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newAudienceCase(audienceApi(isolatedApi, true), audienceClaims(openApi))
			c.handler.SetAudienceResourceStore(registeredResources())
			c.validated.Api = api
			c.requireActive(t, false)
			requireRecords(t, c.logs, refusalRecord(isolatedApi))
		})
	}
}

func TestIntrospectionToleratesIncompleteCallers(t *testing.T) {
	t.Parallel()
	key := newSigningKey(t)
	unnamed := audienceApi("", true)
	incomplete := &storage_models.ApiResource{RequireResourceGap: true, Scopes: []string{"mix"}}
	for name, caller := range map[string]*storage_models.ApiResource{"no name": unnamed, "no resource": incomplete} {
		for _, accept := range []string{"", wicket.MediaTypesTokenIntrospectionJwt} {
			t.Run(name+"/"+accept, func(t *testing.T) {
				t.Parallel()
				c := newAudienceCase(caller, audienceClaims("", openApi))
				c.handler.SetAudienceResourceStore(registeredResources())
				c.handler.ServeSignedResponses(&fakeSigningKeys{credential: &tokens.SigningCredentials{Key: key, Algorithm: "ES256"}}, fixedIssuer("https://as.example"), fixedClock{now: time.Unix(0, 0)})
				recorder := httptest.NewRecorder()
				if err := c.handler.Process(recorder, jwtIntrospectionRequest(accept)); err != nil {
					t.Fatalf("Process: %v", err)
				}
				if c.generator.last.IsActive {
					t.Fatal("the token is active")
				}
				requireRecords(t, c.logs, refusalRecord(""))
			})
		}
	}
	t.Run("not isolated and no resource", func(t *testing.T) {
		t.Parallel()
		c := newAudienceCase(&storage_models.ApiResource{Scopes: []string{"mix"}}, audienceClaims(isolatedApi))
		c.handler.SetAudienceResourceStore(registeredResources())
		c.requireActive(t, false)
	})
	t.Run("no API resource", func(t *testing.T) {
		t.Parallel()
		resources := registeredResources()
		c := newAudienceCase(nil, audienceClaims(isolatedApi))
		c.validated.Api = audienceApi(openApi, false)
		c.handler.SetAudienceResourceStore(resources)
		c.requireActive(t, true)
		requireRecords(t, c.logs)
		if len(resources.asked) != 0 {
			t.Fatalf("lookups = %q", resources.asked)
		}
	})
}

func TestIntrospectionRefusalLeavesTheValidatedRequestAlone(t *testing.T) {
	t.Parallel()
	for name, caller := range map[string]*storage_models.ApiResource{
		"isolated": audienceApi(isolatedApi, true),
		"open":     audienceApi(openApi, false),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tokenClaims := audienceClaims(otherIsolatedApi)
			c := newAudienceCase(caller, tokenClaims)
			c.handler.SetAudienceResourceStore(registeredResources())
			c.validated.Api = audienceApi(thirdApi, false)
			before := *c.validated
			c.requireActive(t, false)
			if !reflect.DeepEqual(*c.validated, before) || !c.validated.IsActive || len(c.validated.Claims) != len(tokenClaims) {
				t.Fatalf("the validated request was changed: %+v", c.validated)
			}
			got := c.generator.last
			if got == c.validated || got.IsActive || got.Claims != nil || got.Error != nil {
				t.Fatalf("the generator received %+v", got)
			}
			if got.Token != "token-value" || got.Api != caller || !reflect.DeepEqual(got.Parameters, before.Parameters) {
				t.Fatalf("the generator received %+v", got)
			}
		})
	}
}

// TestStoreErrRedactionIntrospectionHandler drives Process through a failing
// lookup of the API resources of an audience: nothing is answered, the error
// names the operation and the store error type and reaches the echo store
// error, and neither the error nor the log carries the echo marker or an
// argument.
func TestStoreErrRedactionIntrospectionHandler(t *testing.T) {
	t.Parallel()
	key := newSigningKey(t)
	for _, accept := range []string{"", wicket.MediaTypesTokenIntrospectionJwt} {
		t.Run("accept "+accept, func(t *testing.T) {
			t.Parallel()
			resources := &storeerrecho.ResourceStore{Fail: storeerrecho.Only("FindApiResourcesByName")}
			c := newAudienceCase(audienceApi(openApi, false), audienceClaims(isolatedApi))
			c.handler.SetAudienceResourceStore(resources)
			keys := &fakeSigningKeys{credential: &tokens.SigningCredentials{Key: key, Algorithm: "ES256"}}
			c.handler.ServeSignedResponses(keys, fixedIssuer("https://as.example"), fixedClock{now: time.Unix(0, 0)})
			recorder := httptest.NewRecorder()

			err := c.handler.Process(recorder, jwtIntrospectionRequest(accept))

			if !resources.Called("FindApiResourcesByName") {
				t.Fatal("the resource store was not asked")
			}
			if err == nil || !errors.Is(err, storeerrecho.ErrEcho) {
				t.Fatalf("error = %v, want one that reaches the echo store error", err)
			}
			if want := "find API resources of the token audience: *storeerrecho.Error"; err.Error() != want {
				t.Fatalf("error = %q, want %q", err.Error(), want)
			}
			if recorder.Body.Len() != 0 || len(recorder.Header()) != 0 || c.generator.last != nil || len(keys.allowed) != 0 {
				t.Fatalf("a response was made: %v %q", recorder.Header(), recorder.Body.String())
			}
			requireRecords(t, c.logs)
			if leaks := storeerrecho.Leaks(err.Error(), isolatedApi, "token-value"); len(leaks) > 0 {
				t.Fatalf("error carries %q: %v", leaks, err)
			}
		})
	}
}
