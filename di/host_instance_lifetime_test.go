// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_impl "github.com/gonewx/wicket/validators/impl"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// hostResource stands for what an instance of the host holds, such as a
// connection pool. It counts the calls made after it was closed.
type hostResource struct {
	closed, used, usedAfterClose atomic.Int32
}

func (r *hostResource) Close() error { r.closed.Add(1); return nil }

func (r *hostResource) use() {
	r.used.Add(1)
	if r.closed.Load() > 0 {
		r.usedAfterClose.Add(1)
	}
}

// asyncResource has CloseAsync only.
type asyncResource struct{ closed atomic.Int32 }

func (r *asyncResource) CloseAsync(context.Context) error { r.closed.Add(1); return nil }

func subjectAlice() *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(
		claims.WithAuthenticationType("test"),
		claims.WithClaims([]*claims.Claim{claims.NewClaim(claims.WithClaimType("sub"), claims.WithClaimValue("alice"))}),
	)))
}

// The plain types below have no method to close them; use, when set,
// is called with every call.
type plainProfileService struct{ use func() }

func (s *plainProfileService) called() {
	if s.use != nil {
		s.use()
	}
}
func (s *plainProfileService) GetProfileData(*contexts.ProfileDataRequestContext) { s.called() }
func (s *plainProfileService) IsActive(ctx *contexts.IsActiveContext) {
	s.called()
	ctx.IsActive = true
}

type plainPasswordValidator struct{ use func() }

func (v *plainPasswordValidator) Validate(ctx *validators_contexts.ResourceOwnerPasswordValidationContext) error {
	if v.use != nil {
		v.use()
	}
	ctx.Result = validators_models.NewGrantValidationResult(
		validators_models.WithGrantValidationResultSubject("alice", "password", time.Now(), nil, wicket.LocalIdentityProvider, nil),
	)
	return nil
}

type plainUserValidator struct{ use func() }

func (v *plainUserValidator) Validate(_ context.Context, validation *validators_models.BackchannelAuthenticationUserValidationContext) error {
	if v.use != nil {
		v.use()
	}
	validation.Subject = subjectAlice()
	return nil
}

type plainParametersStore struct{ entries *sync.Map }

func newPlainParametersStore() *plainParametersStore {
	return &plainParametersStore{entries: &sync.Map{}}
}

func (s *plainParametersStore) Write(_ context.Context, message *messages.Message[url.Values]) (string, error) {
	s.entries.Store("handle", message)
	return "handle", nil
}

func (s *plainParametersStore) Read(_ context.Context, handle string) (*messages.Message[url.Values], error) {
	message, found := s.entries.Load(handle)
	if !found {
		return nil, errors.New("no such handle")
	}
	return message.(*messages.Message[url.Values]), nil
}

func (s *plainParametersStore) Delete(_ context.Context, handle string) error {
	s.entries.Delete(handle)
	return nil
}

// closableHostInstances are one instance of each kind the host keeps.
type closableHostInstances struct {
	profile, password, user, parameters hostResource
}

func (i *closableHostInstances) all() map[string]*hostResource {
	return map[string]*hostResource{"profile service": &i.profile, "password validator": &i.password, "user validator": &i.user, "parameters store": &i.parameters}
}

func (i *closableHostInstances) requireClosed(t *testing.T, want int32) {
	t.Helper()
	for name, resource := range i.all() {
		require.Equal(t, want, resource.closed.Load(), name)
	}
}

func (i *closableHostInstances) inject(c *ServerConfig) {
	profile := struct {
		services.ProfileService
		*hostResource
	}{&plainProfileService{i.profile.use}, &i.profile}
	c.SetProfileProvider(func() services.ProfileService { return profile })
	c.SetResourceOwnerValidator(struct {
		validators.ResourceOwnerPasswordValidator
		*hostResource
	}{&plainPasswordValidator{i.password.use}, &i.password})
	c.SetBackchannelAuthenticationUserValidator(struct {
		validators.BackchannelAuthenticationUserValidator
		*hostResource
	}{&plainUserValidator{i.user.use}, &i.user})
	c.SetAuthorizationParametersMessageStore(struct {
		storage.AuthorizationParametersMessageStore
		*hostResource
	}{newPlainParametersStore(), &i.parameters})
}

// resolveHostPorts resolves the four ports from a provider.
func resolveHostPorts(p godi.Provider) (services.ProfileService, validators.ResourceOwnerPasswordValidator, validators.BackchannelAuthenticationUserValidator, storage.AuthorizationParametersMessageStore) {
	return godi.GetRequired[services.ProfileService](p),
		godi.GetRequired[validators.ResourceOwnerPasswordValidator](p),
		godi.GetRequired[validators.BackchannelAuthenticationUserValidator](p),
		godi.GetRequired[storage.AuthorizationParametersMessageStore](p)
}

func TestRequestScopeAcceptsAsyncCloseOnly(t *testing.T) {
	t.Parallel()
	for name, inject := range map[string]func(*ServerConfig, *asyncResource){
		"profile service": func(c *ServerConfig, r *asyncResource) {
			c.SetProfileProvider(func() services.ProfileService {
				return struct {
					services.ProfileService
					*asyncResource
				}{&plainProfileService{}, r}
			})
		},
		"password validator": func(c *ServerConfig, r *asyncResource) {
			c.SetResourceOwnerValidator(struct {
				validators.ResourceOwnerPasswordValidator
				*asyncResource
			}{&plainPasswordValidator{}, r})
		},
		"user validator": func(c *ServerConfig, r *asyncResource) {
			c.SetBackchannelAuthenticationUserValidator(struct {
				validators.BackchannelAuthenticationUserValidator
				*asyncResource
			}{&plainUserValidator{}, r})
		},
		"parameters store": func(c *ServerConfig, r *asyncResource) {
			c.SetAuthorizationParametersMessageStore(struct {
				storage.AuthorizationParametersMessageStore
				*asyncResource
			}{newPlainParametersStore(), r})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := newAssemblyRoot(t)
			logs := &bytes.Buffer{}
			root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
			var resource asyncResource
			inject(root.ServerConfig(), &resource)
			root.ServerConfig().Freeze()

			hosting.ScopeMiddleware(root)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				scope := hosting.ScopeFrom(r.Context())
				godi.GetRequired[services.ProfileService](scope)
				godi.GetRequired[validators.ResourceOwnerPasswordValidator](scope)
				godi.GetRequired[validators.BackchannelAuthenticationUserValidator](scope)
				godi.Get[storage.AuthorizationParametersMessageStore](scope)
			})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

			require.NotContains(t, logs.String(), "request scope close failed")
			require.Zero(t, resource.closed.Load())
			require.NoError(t, root.Close())
			require.Zero(t, resource.closed.Load())
		})
	}
}

// An instance without a method to close it is handed out as it is, except that
// the password validator is always called through a type that checks its answer.
func TestHostInstanceWithoutCloseIsUnchanged(t *testing.T) {
	t.Parallel()
	validated := 0
	profile, password, user, parameters := &plainProfileService{}, &plainPasswordValidator{func() { validated++ }}, &plainUserValidator{}, newPlainParametersStore()
	root := newAssemblyRoot(t)
	config := root.ServerConfig()
	config.SetProfileProvider(func() services.ProfileService { return profile })
	config.SetResourceOwnerValidator(password)
	config.SetBackchannelAuthenticationUserValidator(user)
	config.SetAuthorizationParametersMessageStoreProvider(func() storage.AuthorizationParametersMessageStore { return parameters })
	config.Freeze()
	scope := root.CreateScope()
	defer func() { require.NoError(t, scope.Close()) }()

	require.Same(t, profile, config.ProfileProvider()())
	require.Same(t, user, config.BackchannelAuthenticationUserValidator())
	require.Same(t, parameters, config.AuthorizationParametersMessageStore())
	resolvedProfile, resolvedPassword, resolvedUser, resolvedParameters := resolveHostPorts(scope)
	require.Same(t, profile, resolvedProfile)
	for i, validator := range []validators.ResourceOwnerPasswordValidator{config.ResourceOwnerValidator(), resolvedPassword} {
		require.False(t, closable(validator), "%T", validator)
		validation := validators_contexts.NewResourceOwnerPasswordValidationContext()
		require.NoError(t, validator.Validate(validation))
		require.Equal(t, i+1, validated)
		require.NoError(t, validation.Result.Error)
		require.Equal(t, "alice", validation.Result.Subject.FindFirst("sub").Value)
	}
	require.Same(t, user, resolvedUser)
	require.Same(t, parameters, resolvedParameters)

	// Without an instance the built-in ones are used as before.
	root = newAssemblyRoot(t)
	config = root.ServerConfig()
	config.SetProfileProvider(func() services.ProfileService { return nil })
	config.SetAuthorizationParametersMessageStoreProvider(func() storage.AuthorizationParametersMessageStore { return nil })
	config.Freeze()
	require.IsType(t, &services_impl.ProfileService{}, godi.GetRequired[services.ProfileService](root))
	require.IsType(t, &validators_impl.NotSupportedResourceOwnerPasswordValidator{}, godi.GetRequired[validators.ResourceOwnerPasswordValidator](root))
	require.IsType(t, &validators_impl.BackchannelAuthenticationUserValidator{}, godi.GetRequired[validators.BackchannelAuthenticationUserValidator](root))
	require.Nil(t, config.ResourceOwnerValidator())
	require.Nil(t, config.BackchannelAuthenticationUserValidator())
	require.Nil(t, config.AuthorizationParametersMessageStore())
	require.Nil(t, NewServerConfig().ProfileProvider())
}

// An instance with a method to close it is handed out behind a type with the
// methods of its interface only.
func TestClosableHostInstanceIsHandedOutWithoutClose(t *testing.T) {
	t.Parallel()
	root := newAssemblyRoot(t)
	config := root.ServerConfig()
	var instances closableHostInstances
	instances.inject(config)
	config.Freeze()
	profile, password, user, parameters := resolveHostPorts(root)
	for _, instance := range []any{
		profile, password, user, parameters,
		config.ProfileProvider()(), config.ResourceOwnerValidator(), config.BackchannelAuthenticationUserValidator(), config.AuthorizationParametersMessageStore(),
	} {
		require.NotNil(t, instance)
		_, closer := instance.(io.Closer)
		require.False(t, closer, "%T", instance)
	}
	active := &contexts.IsActiveContext{Subject: subjectAlice()}
	profile.IsActive(active)
	require.True(t, active.IsActive)
	require.Equal(t, int32(1), instances.profile.used.Load())
	require.NoError(t, password.Validate(validators_contexts.NewResourceOwnerPasswordValidationContext()))
	require.Equal(t, int32(1), instances.password.used.Load())
	require.NoError(t, root.Close())
	instances.requireClosed(t, 0)
}

// A function of the host may return a new instance on every call. The host
// owns these as well, so nothing closes them.
func TestProviderInstancesAreNotClosed(t *testing.T) {
	t.Parallel()
	var (
		mu                 sync.Mutex
		profiles, storages []*hostResource
	)
	record := func(list *[]*hostResource) *hostResource {
		mu.Lock()
		defer mu.Unlock()
		resource := &hostResource{}
		*list = append(*list, resource)
		return resource
	}
	entries := &sync.Map{}
	root := newAssemblyRoot(t)
	config := root.ServerConfig()
	config.SetProfileProvider(func() services.ProfileService {
		resource := record(&profiles)
		return struct {
			services.ProfileService
			*hostResource
		}{&plainProfileService{resource.use}, resource}
	})
	config.SetAuthorizationParametersMessageStoreProvider(func() storage.AuthorizationParametersMessageStore {
		return struct {
			storage.AuthorizationParametersMessageStore
			*hostResource
		}{&plainParametersStore{entries}, record(&storages)}
	})
	config.Freeze()

	handle := ""
	for range 3 {
		scope := root.CreateScope()
		profile := godi.GetRequired[services.ProfileService](scope)
		active := &contexts.IsActiveContext{Subject: subjectAlice()}
		profile.IsActive(active)
		require.True(t, active.IsActive)

		store := godi.GetRequired[storage.AuthorizationParametersMessageStore](scope)
		if handle == "" {
			var err error
			handle, err = store.Write(t.Context(), messages.NewMessage(url.Values{"scope": {"openid"}}))
			require.NoError(t, err)
		}
		message, err := store.Read(t.Context(), handle)
		require.NoError(t, err)
		require.Equal(t, "openid", message.Data.Get("scope"))
		require.NoError(t, scope.Close())
	}
	require.NoError(t, root.Close())

	mu.Lock()
	defer mu.Unlock()
	require.GreaterOrEqual(t, len(profiles), 3)
	require.GreaterOrEqual(t, len(storages), 3)
	for _, resource := range append(profiles, storages...) {
		require.Zero(t, resource.closed.Load())
	}
}

func TestDisconnectedRequestLeavesHostInstancesOpen(t *testing.T) {
	t.Parallel()
	root := newAssemblyRoot(t)
	var instances closableHostInstances
	instances.inject(root.ServerConfig())
	root.ServerConfig().Freeze()

	started, disconnected, proceed, finished := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	handler := hosting.ScopeMiddleware(root)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		profile, password, user, parameters := resolveHostPorts(hosting.ScopeFrom(r.Context()))
		close(started)
		<-r.Context().Done()
		close(disconnected)
		<-proceed
		active := &contexts.IsActiveContext{Subject: subjectAlice()}
		profile.IsActive(active)
		if !active.IsActive {
			t.Error("the profile service does not work after the client left")
		}
		if err := password.Validate(&validators_contexts.ResourceOwnerPasswordValidationContext{}); err != nil {
			t.Error(err)
		}
		if err := user.Validate(context.WithoutCancel(r.Context()), &validators_models.BackchannelAuthenticationUserValidationContext{}); err != nil {
			t.Error(err)
		}
		if _, err := parameters.Write(context.WithoutCancel(r.Context()), messages.NewMessage(url.Values{})); err != nil {
			t.Error(err)
		}
	}))
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		handler.ServeHTTP(w, r)
	}))
	defer testServer.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, testServer.URL, nil)
	require.NoError(t, err)
	answered := make(chan error, 1)
	go func() {
		response, err := testServer.Client().Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		answered <- err
	}()
	<-started
	cancel()
	require.ErrorIs(t, <-answered, context.Canceled)
	<-disconnected
	instances.requireClosed(t, 0)
	close(proceed)
	<-finished
	instances.requireClosed(t, 0)
	for name, resource := range instances.all() {
		require.Zero(t, resource.usedAfterClose.Load(), name)
	}
}

func TestRootCloseLeavesHostInstancesOpen(t *testing.T) {
	t.Parallel()
	root := newAssemblyRoot(t)
	config := root.ServerConfig()
	var (
		instances closableHostInstances
		store     closeCounter
	)
	instances.inject(config)
	config.SetPersistedGrantStore(struct {
		storage.PersistedGrantStore
		*closeCounter
	}{storage_memory.NewMemoryPersistedGrantStore(), &store})
	config.Freeze()

	resolveHostPorts(root)
	scope := root.CreateScope()
	resolveHostPorts(scope)
	_, _ = godi.GetRequired[storage.PersistedGrantStore](scope).Get(t.Context(), "missing")
	require.NoError(t, scope.Close())
	require.Zero(t, store.closed.Load())

	require.NoError(t, root.Close())
	require.Equal(t, int32(1), store.closed.Load())
	instances.requireClosed(t, 0)

	for _, resource := range instances.all() {
		require.NoError(t, resource.Close())
	}
	instances.requireClosed(t, 1)
}

// Shared instances serve concurrent password and CIBA requests and are still
// open after them.
func TestConcurrentRequestsShareHostInstances(t *testing.T) {
	t.Parallel()
	const requests = 100

	root := newAssemblyRoot(t)
	config := root.ServerConfig()
	var (
		instances closableHostInstances
		store     closeCounter
	)
	instances.inject(config)
	config.SetBackchannelAuthenticationRequestStore(struct {
		storage.BackchannelAuthenticationRequestStore
		*closeCounter
	}{storage_memory.NewMemoryBackchannelAuthenticationRequestStore(), &store})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	credential, err := tokens.NewSigningCredentials(key, tokens.WithAlgorithm("RS256"), tokens.WithKid("key"))
	require.NoError(t, err)
	config.SetSigningCredentialStores([]storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(credential)})
	config.SetValidationKeysStores([]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{{Key: &key.PublicKey, SigningAlgorithm: "RS256"}})})
	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256("secret")
	client := storage_models.NewClient()
	client.ClientId = "client"
	require.NoError(t, client.SetAllowedGrantTypes([]string{wicket.GrantTypePassword, wicket.GrantTypeBackchannelAuthentication}))
	client.ClientSecrets = []*storage_models.Secret{secret}
	client.AllowedScopes = []string{"openid", "api"}
	config.SetClients([]*storage_models.Client{client})
	config.SetIdentityScopes([]*storage_models.IdentityResource{storage_models.IdentityResourcesOpenId()})
	api := storage_models.NewApiScope()
	api.Name = "api"
	config.SetApiScopes([]*storage_models.ApiScope{api})
	config.Freeze()
	srv, err := server.DefaultServer(root)
	require.NoError(t, err)
	testServer := httptest.NewServer(srv.UseWicket()(http.NotFoundHandler()))
	defer testServer.Close()

	post := func(path string, form url.Values) (map[string]any, error) {
		form.Set("client_id", "client")
		form.Set("client_secret", "secret")
		response, err := testServer.Client().PostForm(testServer.URL+path, form)
		if err != nil {
			return nil, err
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s answered %d: %s", path, response.StatusCode, body)
		}
		document := map[string]any{}
		return document, json.Unmarshal(body, &document)
	}
	issue := func(form url.Values) error {
		document, err := post("/connect/token", form)
		if err == nil && document["access_token"] == nil {
			err = errors.New("no access token")
		}
		return err
	}
	decisions := root.NewBackchannelAuthenticationDecisionService()
	var group sync.WaitGroup
	for range requests {
		group.Go(func() {
			if err := issue(url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice"}, "scope": {"openid api"}}); err != nil {
				t.Errorf("password: %v", err)
			}
		})
		group.Go(func() {
			document, err := post("/connect/ciba", url.Values{"scope": {"openid api"}, "login_hint": {"alice"}})
			if err != nil {
				t.Errorf("CIBA request: %v", err)
				return
			}
			id, _ := document["auth_req_id"].(string)
			if err := decisions.Approve(context.Background(), id, nil, []string{"openid", "api"}); err != nil {
				t.Errorf("approve: %v", err)
				return
			}
			if err := issue(url.Values{"grant_type": {wicket.GrantTypeBackchannelAuthentication}, "auth_req_id": {id}}); err != nil {
				t.Errorf("CIBA redemption: %v", err)
			}
		})
	}
	group.Wait()
	testServer.Close()

	require.GreaterOrEqual(t, instances.profile.used.Load(), int32(2*requests))
	require.Equal(t, int32(requests), instances.password.used.Load())
	require.Equal(t, int32(requests), instances.user.used.Load())
	for name, resource := range instances.all() {
		require.Zero(t, resource.usedAfterClose.Load(), name)
	}
	instances.requireClosed(t, 0)
	require.Zero(t, store.closed.Load())

	require.NoError(t, root.Close())
	require.Equal(t, int32(1), store.closed.Load())
	instances.requireClosed(t, 0)
	for _, resource := range instances.all() {
		require.NoError(t, resource.Close())
	}
	instances.requireClosed(t, 1)
}
