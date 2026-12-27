// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	config_options "github.com/gonewx/wicket/config/options"
	responses_models "github.com/gonewx/wicket/responses/models"
	"github.com/gonewx/wicket/services"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func savedClaim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

// savedClaims is what an access token stored with a refresh token up to
// v0.16.0 carries: the whole user, among them claims of an upstream token.
func savedClaims() []*claims.Claim {
	return []*claims.Claim{
		savedClaim("role", "admin"), savedClaim("sub", "alice"), savedClaim("auth_time", int64(1700000000)),
		savedClaim("amr", "pwd"), savedClaim("amr", "otp"), savedClaim("acr", "high"), savedClaim("email", "alice@example.com"),
		savedClaim("role", "reader"), savedClaim("department", "sales"), savedClaim("iss", "https://upstream.example"),
		savedClaim("nonce", "upstream-nonce"), savedClaim("sid", "s1"), savedClaim("client_id", "client"),
		savedClaim("scope", "orders.read"), savedClaim("jti", "saved-jti"),
	}
}

func savedPrincipal(list []*claims.Claim) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithClaims(list))))
}

// sharingRefreshStore hands out the pointer it holds. updateErr, when set, is
// what every update answers.
type sharingRefreshStore struct {
	storage.RefreshTokenStore
	held      *storage_models.RefreshToken
	updated   *storage_models.RefreshToken
	updateErr error
}

func (s *sharingRefreshStore) GetRefreshToken(context.Context, string) (*storage_models.RefreshToken, error) {
	return s.held, nil
}

func (s *sharingRefreshStore) UpdateRefreshToken(_ context.Context, _ string, token *storage_models.RefreshToken, _ int) error {
	if s.updateErr != nil {
		return s.updateErr
	}
	s.updated = token
	return nil
}

// issuedTokens keeps the token models serialized.
type issuedTokens struct{ models []*storage_models.Token }

func (i *issuedTokens) CreateToken(_ context.Context, token *storage_models.Token) (string, error) {
	i.models = append(i.models, token)
	return "signed", nil
}

func (i *issuedTokens) last() *storage_models.Token { return i.models[len(i.models)-1] }

// plainTokenService is a host's wrapper that offers no optional method.
type plainTokenService struct{ services.TokenService }

// forwardingTokenService is a host's wrapper that forwards the filter.
type forwardingTokenService struct{ services.TokenService }

func (s forwardingTokenService) FilterSavedTokenClaims(ctx context.Context, saved []*claims.Claim, request *responses_models.TokenCreationRequest) ([]*claims.Claim, error) {
	return s.TokenService.(services.SavedTokenClaimsFilter).FilterSavedTokenClaims(ctx, saved, request)
}

type savedSelector func(*claims.ClaimsPrincipal) ([]*claims.Claim, error)

func (f savedSelector) GetIdentityTokenClaims(subject *claims.ClaimsPrincipal, _ *validators_models.ResourceValidationResult, _ bool, _ *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	return f(subject)
}

func (f savedSelector) GetAccessTokenClaims(subject *claims.ClaimsPrincipal, _ *validators_models.ResourceValidationResult, _ *validators_models.ValidatedRequest) ([]*claims.Claim, error) {
	return f(subject)
}

type savedSetup struct {
	registered []string
	selector   services.ClaimsService
	unscoped   bool
	wrap       func(services.TokenService) services.TokenService
	update     bool
	reference  bool
	dropJwtId  bool
	updateErr  error
	saved      []*claims.Claim
}

type savedFixture struct {
	store      *sharingRefreshStore
	issued     *issuedTokens
	references *storage_impl.ReferenceTokenStore
	client     *storage_models.Client
	api        *storage_models.ApiResource
	validated  *validators_models.ValidatedTokenRequest
	generator  *TokenResponseGenerator
	saved      *storage_models.Token
}

func newSavedFixture(s savedSetup) *savedFixture {
	f := &savedFixture{issued: &issuedTokens{}, references: storage_impl.NewReferenceTokenStore()}
	f.client = storage_models.NewClient()
	f.client.ClientId = "client"
	f.client.UpdateAccessTokenClaimsOnRefresh = s.update
	f.client.IncludeJwtId = !s.dropJwtId
	if s.reference {
		f.client.AccessTokenType = wicket.AccessTokenTypeReference
	}
	if s.saved == nil {
		s.saved = savedClaims()
	}
	f.saved = &storage_models.Token{
		Type: wicket.TokenTypesAccessToken, ClientId: "client", Issuer: "https://issuer.example", Audiences: []string{"orders"},
		AllowedSigningAlgorithms: []string{"RS256"}, CreationTime: orderClock{}.Now().Add(-time.Hour), Lifetime: 60, IncludeJwtId: true,
		Confirmation: "{\"x5t#S256\":\"former\"}", Claims: s.saved,
	}
	refresh := storage_models.NewRefreshToken()
	refresh.ClientId = "client"
	refresh.Subject = savedPrincipal(savedClaims())
	refresh.AuthorizedScopes = []string{"orders.read", "offline_access"}
	refresh.CreationTime = orderClock{}.Now()
	refresh.Lifetime = 3600
	refresh.SetAccessToken(f.saved, "")
	f.store = &sharingRefreshStore{held: refresh, updateErr: s.updateErr}

	f.api = storage_models.NewApiResource()
	f.api.Name = "orders"
	f.api.Scopes = []string{"orders.read"}
	f.api.UserClaims = s.registered
	scope := storage_models.NewApiScope()
	scope.Name = "orders.read"
	f.validated = validators_models.NewValidatedTokenRequest()
	f.validated.SetClient(f.client, nil, "")
	f.validated.ClientId = "client"
	f.validated.GrantType = wicket.GrantTypeRefreshToken
	f.validated.RefreshToken = refresh
	f.validated.RefreshTokenHandle = "handle"
	f.validated.ValidatedResources = validators_models.NewResourceValidationResultWithResources(storage_models.NewResources(
		storage_models.WithResourcesApiResources([]*storage_models.ApiResource{f.api}),
		storage_models.WithResourcesApiScopes([]*storage_models.ApiScope{scope}),
	))

	inner := services_impl.NewTokenService(s.selector, f.references, f.issued, orderClock{}, nil, config_options.NewWicketOptions(), slog.Default(), nil, nil)
	inner.SetUnscopedClaims(s.unscoped)
	tokens := services.TokenService(inner)
	if s.wrap != nil {
		tokens = s.wrap(inner)
	}
	refreshTokens := services_impl.NewRefreshTokenService(f.store, services_impl.NewHandleGenerationService())
	refreshTokens.SetClock(orderClock{})
	f.generator = NewTokenResponseGenerator(orderClock{}, tokens, refreshTokens, nil, nil, nil, slog.Default())
	return f
}

func (f *savedFixture) refresh() (*responses_models.TokenResponse, error) {
	return f.generator.Handle(context.Background(), validators_models.NewTokenRequestValidationResult(f.validated))
}

func typesOf(list []*claims.Claim) []string {
	out := []string{}
	for _, c := range list {
		out = append(out, c.Type)
	}
	return out
}

func valuesOf(list []*claims.Claim, claimType string) []any {
	var out []any
	for _, c := range list {
		if c.Type == claimType {
			out = append(out, c.Value)
		}
	}
	return out
}

// snapshot copies token and its claims by value.
func snapshot(token *storage_models.Token) (storage_models.Token, []claims.Claim) {
	model := *token
	model.Audiences = slices.Clone(token.Audiences)
	model.AllowedSigningAlgorithms = slices.Clone(token.AllowedSigningAlgorithms)
	model.Claims = slices.Clone(token.Claims)
	list := []claims.Claim{}
	for _, c := range token.Claims {
		list = append(list, *c)
	}
	return model, list
}

var reissuedAlways = []string{"sub", "auth_time", "amr", "amr", "acr", "sid", "client_id", "scope", "jti"}

func TestReissuedAccessTokenCarriesRegisteredClaimsOnly(t *testing.T) {
	t.Parallel()

	withRole := []string{"role", "sub", "auth_time", "amr", "amr", "acr", "role", "sid", "client_id", "scope", "jti"}
	for name, tc := range map[string]struct {
		setup savedSetup
		want  []string
	}{
		"nothing registered":                {want: reissuedAlways},
		"role registered":                   {setup: savedSetup{registered: []string{"role"}}, want: withRole},
		"server claims registered":          {setup: savedSetup{registered: []string{"iss", "nonce", "jti"}}, want: reissuedAlways},
		"without a jwt id":                  {setup: savedSetup{dropJwtId: true}, want: reissuedAlways[:len(reissuedAlways)-1]},
		"wrapper without the filter":        {setup: savedSetup{registered: []string{"role"}, wrap: func(s services.TokenService) services.TokenService { return plainTokenService{s} }}, want: withRole},
		"wrapper without it, unscoped":      {setup: savedSetup{unscoped: true, wrap: func(s services.TokenService) services.TokenService { return plainTokenService{s} }}, want: reissuedAlways},
		"unscoped":                          {setup: savedSetup{unscoped: true}, want: typesOf(savedClaims())},
		"unscoped through a forwarding one": {setup: savedSetup{unscoped: true, wrap: func(s services.TokenService) services.TokenService { return forwardingTokenService{s} }}, want: typesOf(savedClaims())},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSavedFixture(tc.setup)
			model, list := snapshot(f.saved)
			for range 2 {
				_, err := f.refresh()
				require.NoError(t, err)
				issued := f.issued.last()
				require.Equal(t, tc.want, typesOf(issued.Claims))
				for _, claimType := range []string{"sub", "auth_time", "acr", "amr", "sid", "client_id", "scope"} {
					require.Equal(t, valuesOf(savedClaims(), claimType), valuesOf(issued.Claims, claimType), claimType)
				}
				require.NotEqual(t, []any{"saved-jti"}, valuesOf(issued.Claims, "jti"))
				require.Equal(t, orderClock{}.Now(), issued.CreationTime)
				require.Equal(t, f.client.AccessTokenLifetime, issued.Lifetime)

				require.Same(t, f.saved, f.store.updated.GetAccessToken(""), "the saved model is written back")
				gotModel, gotList := snapshot(f.saved)
				require.Equal(t, model, gotModel)
				require.Equal(t, list, gotList)
				require.Equal(t, typesOf(savedClaims()), typesOf(f.store.updated.Subject.Claims()))
			}
		})
	}
}

func TestReissuedReferenceTokenCarriesRegisteredClaimsOnly(t *testing.T) {
	t.Parallel()

	f := newSavedFixture(savedSetup{reference: true})
	response, err := f.refresh()
	require.NoError(t, err)
	record, err := f.references.GetReferenceToken(context.Background(), response.AccessToken)
	require.NoError(t, err)
	// The saved confirmation is kept as no confirmation service replaces it.
	require.Equal(t, append(slices.Clone(reissuedAlways), "cnf"), typesOf(record.Claims))
}

func TestReassembledAccessTokenCarriesRegisteredClaimsOnly(t *testing.T) {
	t.Parallel()

	f := newSavedFixture(savedSetup{update: true})
	_, err := f.refresh()
	require.NoError(t, err)
	require.Equal(t, []string{"sub", "auth_time", "amr", "amr", "acr", "sid", "client_id", "scope", "jti"}, typesOf(f.issued.last().Claims))
	require.Same(t, f.issued.last(), f.store.updated.GetAccessToken(""), "the new model replaces the saved one")
	require.Equal(t, typesOf(savedClaims()), typesOf(f.store.updated.Subject.Claims()))
}

func TestReissueFollowsTheCurrentRegistration(t *testing.T) {
	t.Parallel()

	reissue := func(f *savedFixture, registered ...string) []any {
		f.api.UserClaims = registered
		_, err := f.refresh()
		require.NoError(t, err)
		return valuesOf(f.issued.last().Claims, "role")
	}
	f := newSavedFixture(savedSetup{})
	require.Equal(t, []any{"admin", "reader"}, reissue(f, "role"))
	require.Empty(t, reissue(f), "the registration was withdrawn")
	require.Equal(t, []any{"admin", "reader"}, reissue(f, "role"), "the saved claims still hold the role")

	narrow := newSavedFixture(savedSetup{saved: []*claims.Claim{savedClaim("sub", "alice"), savedClaim("client_id", "client")}})
	require.Empty(t, reissue(narrow, "role"), "the saved claims never held the role")
	narrow.client.UpdateAccessTokenClaimsOnRefresh = true
	require.Equal(t, []any{"admin", "reader"}, reissue(narrow, "role"))
}

func TestSharedSavedTokenIsNotChanged(t *testing.T) {
	t.Parallel()

	changing := savedSelector(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
		for _, c := range subject.Claims() {
			c.Value = "changed in place"
		}
		return subject.Claims(), nil
	})
	for name, tc := range map[string]struct {
		updateErr error
		want      error
	}{
		"success":          {},
		"failed write":     {updateErr: errors.New("refresh token store unavailable")},
		"version conflict": {updateErr: storage.ErrVersionConflict, want: wicket.TokenErrorsInvalidGrant},
	} {
		for selectorName, selector := range map[string]services.ClaimsService{"default": nil, "changing": changing} {
			for _, dropJwtId := range []bool{false, true} {
				jwtId := map[bool]string{false: "with jwt id", true: "without jwt id"}[dropJwtId]
				t.Run(name+"/"+selectorName+"/"+jwtId, func(t *testing.T) {
					t.Parallel()
					f := newSavedFixture(savedSetup{updateErr: tc.updateErr, selector: selector, dropJwtId: dropJwtId})
					model, list := snapshot(f.saved)
					_, err := f.refresh()
					switch {
					case tc.updateErr == nil:
						require.NoError(t, err)
					case tc.want != nil:
						require.ErrorIs(t, err, tc.want)
					default:
						require.Error(t, err)
					}
					require.Same(t, f.saved, f.store.held.GetAccessToken(""))
					gotModel, gotList := snapshot(f.saved)
					require.Equal(t, model, gotModel)
					require.Equal(t, list, gotList)
				})
			}
		}
	}
}

// serialized returns list as a store that keeps grants as JSON hands it back.
func serialized(t *testing.T, list []*claims.Claim) []*claims.Claim {
	t.Helper()
	serializer := storage_impl.NewPersistentGrantSerializer()
	refresh := storage_models.NewRefreshToken()
	refresh.SetAccessToken(&storage_models.Token{Claims: list}, "")
	raw, err := serializer.Serialize(refresh)
	require.NoError(t, err)
	read, err := serializer.Deserialize[storage_models.RefreshToken](raw)
	require.NoError(t, err)
	return read.GetAccessToken("").Claims
}

// A host's claims service returns the Go types of its user database, whatever
// types the saved claims have after the store read them back.
func TestHostClaimsSurviveSerializationOfTheSavedToken(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		saved, released any
		dropped         bool
	}{
		"string":               {saved: "sales", released: "sales"},
		"bool":                 {saved: true, released: true},
		"int":                  {saved: 5, released: 5},
		"int64":                {saved: int64(5), released: int64(5)},
		"strings":              {saved: []string{"a", "b"}, released: []string{"a", "b"}},
		"map with numbers":     {saved: map[string]any{"id": 5, "in": map[string]any{"ids": []int{1, 2}}}, released: map[string]any{"id": 5, "in": map[string]any{"ids": []int{1, 2}}}},
		"largest exact int":    {saved: int64(1 << 53), released: int64(1 << 53)},
		"changed int":          {saved: int64(5), released: int64(6), dropped: true},
		"changed strings":      {saved: []string{"a", "b"}, released: []string{"b", "a"}, dropped: true},
		"changed map":          {saved: map[string]any{"id": 5}, released: map[string]any{"id": 6}, dropped: true},
		"number became string": {saved: 5, released: "5", dropped: true},
		"beyond 2^53":          {saved: int64(1<<53 + 1), released: int64(1<<53 + 1)},
		// An earlier version read the number back as 1<<53 and wrote that.
		"rounded int": {saved: float64(1 << 53), released: int64(1<<53 + 1), dropped: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			saved := serialized(t, []*claims.Claim{savedClaim("sub", "alice"), savedClaim("value", tc.saved)})
			f := newSavedFixture(savedSetup{saved: saved, selector: savedSelector(func(*claims.ClaimsPrincipal) ([]*claims.Claim, error) {
				return []*claims.Claim{savedClaim("value", tc.released)}, nil
			})})
			_, err := f.refresh()
			require.NoError(t, err)
			want := []any{saved[1].Value}
			if tc.dropped {
				want = nil
			}
			require.Equal(t, want, valuesOf(f.issued.last().Claims, "value"))
		})
	}
}

func TestSerializedSavedTokenIsReissuedByRegistration(t *testing.T) {
	t.Parallel()

	saved := serialized(t, append(savedClaims(), savedClaim("groups", []string{"a", "b"}), savedClaim("level", int64(5))))
	f := newSavedFixture(savedSetup{saved: saved, registered: []string{"role", "groups", "level"}})
	_, err := f.refresh()
	require.NoError(t, err)
	issued := f.issued.last().Claims
	require.Equal(t, []string{"role", "sub", "auth_time", "amr", "amr", "acr", "role", "sid", "client_id", "scope", "groups", "level", "jti"}, typesOf(issued))
	require.Equal(t, []any{[]any{"a", "b"}}, valuesOf(issued, "groups"))
	require.Equal(t, []any{float64(5)}, valuesOf(issued, "level"))
}

// nestedClaims are saved claims whose values hold maps and slices.
func nestedClaims() []*claims.Claim {
	return []*claims.Claim{
		savedClaim("sub", "alice"),
		savedClaim("act", map[string]any{"sub": "service", "in": map[string]any{"ids": []any{"a", "b"}}}),
		savedClaim("groups", []string{"a", "b"}),
	}
}

// changeNested changes every value nested in the subject it is given.
var changeNested = savedSelector(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
	act := subject.FindFirst("act").Value.(map[string]any)
	act["sub"] = "changed"
	act["in"].(map[string]any)["ids"].([]any)[0] = "changed"
	subject.FindFirst("groups").Value.([]string)[0] = "changed"
	return subject.Claims(), nil
})

func TestHostClaimsServiceCannotChangeNestedSavedValues(t *testing.T) {
	t.Parallel()

	f := newSavedFixture(savedSetup{saved: nestedClaims(), selector: changeNested})
	_, err := f.refresh()
	require.NoError(t, err)
	require.Equal(t, nestedClaims(), f.store.updated.GetAccessToken("").Claims)
	require.Equal(t, []string{"sub", "jti"}, typesOf(f.issued.last().Claims), "the changed values are not the saved ones")
}

// Concurrent refreshes may share the saved token of a store.
func TestConcurrentReissuesShareTheSavedToken(t *testing.T) {
	t.Parallel()

	f := newSavedFixture(savedSetup{saved: nestedClaims(), selector: changeNested})
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			issued, err := f.generator.reissuedAccessToken(context.Background(), f.validated, f.saved)
			if assert.NoError(t, err) {
				assert.Equal(t, []string{"sub"}, typesOf(issued.Claims))
			}
		})
	}
	group.Wait()
	require.Equal(t, nestedClaims(), f.saved.Claims)
}

func TestHostClaimsServiceSeesAnAuthenticatedSubject(t *testing.T) {
	t.Parallel()

	f := newSavedFixture(savedSetup{selector: savedSelector(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
		if !subject.Identity().IsAuthenticated() {
			return nil, nil
		}
		return subject.FindAll("department"), nil
	})})
	_, err := f.refresh()
	require.NoError(t, err)
	require.Equal(t, []any{"sales"}, valuesOf(f.issued.last().Claims, "department"))
}

func TestHostClaimsServiceDecidesTheReissuedClaims(t *testing.T) {
	t.Parallel()

	released := []string{"department"}
	failure := error(nil)
	f := newSavedFixture(savedSetup{selector: savedSelector(func(subject *claims.ClaimsPrincipal) ([]*claims.Claim, error) {
		if failure != nil {
			return nil, failure
		}
		out := []*claims.Claim{savedClaim("added", "x"), savedClaim("role", "root")}
		for _, claimType := range released {
			out = append(out, subject.FindAll(claimType)...)
		}
		return out, nil
	})})
	_, err := f.refresh()
	require.NoError(t, err)
	require.Equal(t, []string{"sub", "auth_time", "amr", "amr", "acr", "department", "sid", "client_id", "scope", "jti"}, typesOf(f.issued.last().Claims))

	released = nil
	_, err = f.refresh()
	require.NoError(t, err)
	require.Equal(t, reissuedAlways, typesOf(f.issued.last().Claims))

	failure = errors.New("directory unavailable")
	f.store.updated = nil
	issued := len(f.issued.models)
	response, err := f.refresh()
	require.ErrorIs(t, err, failure)
	require.Nil(t, response)
	require.Len(t, f.issued.models, issued)
	require.Nil(t, f.store.updated)
}

// Several sub claims are reissued in the order they were saved in.
func TestReissuedSubjectsKeepTheirOrder(t *testing.T) {
	t.Parallel()

	saved := []*claims.Claim{
		savedClaim("email", "dropped"), savedClaim("sub", "first"), savedClaim("role", "admin"), savedClaim("sub", "second"),
		savedClaim("client_id", "client"), savedClaim("sub", "third"),
	}
	for name, wrap := range map[string]func(services.TokenService) services.TokenService{
		"token service":              nil,
		"wrapper without the filter": func(s services.TokenService) services.TokenService { return plainTokenService{s} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSavedFixture(savedSetup{saved: saved, wrap: wrap, registered: []string{"role"}})
			_, err := f.refresh()
			require.NoError(t, err)
			require.Equal(t, []string{"sub", "role", "sub", "client_id", "sub", "jti"}, typesOf(f.issued.last().Claims))
			require.Equal(t, []any{"first", "second", "third"}, valuesOf(f.issued.last().Claims, "sub"))
		})
	}
}
