// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package tokenclaims

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

func claim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

type granted struct {
	identity []string
	api      []string
	apiScope []string
}

func (g granted) result() *validators_models.ResourceValidationResult {
	identity := storage_models.NewIdentityResource()
	identity.UserClaims = g.identity
	api := storage_models.NewApiResource()
	api.UserClaims = g.api
	scope := storage_models.NewApiScope()
	scope.UserClaims = g.apiScope
	result := validators_models.NewResourceValidationResult()
	result.Resources = storage_models.NewResources(
		storage_models.WithResourcesIdentityResources([]*storage_models.IdentityResource{identity, nil, {}}),
		storage_models.WithResourcesApiResources([]*storage_models.ApiResource{api, nil, {}}),
		storage_models.WithResourcesApiScopes([]*storage_models.ApiScope{scope, nil, {}}),
	)
	return result
}

// values lists the types and values of list in order.
func values(list []*claims.Claim) []any {
	out := []any{}
	for _, c := range list {
		out = append(out, c.Type, c.Value)
	}
	return out
}

var serverNames = []string{"iss", "aud", "exp", "iat", "nbf", "jti", "client_id", "scope", "cnf", "nonce", "at_hash", "c_hash", "s_hash", "azp", "reference_token_id"}

func TestSelectionByRegistration(t *testing.T) {
	t.Parallel()

	act := map[string]any{"sub": "service"}
	subject := []*claims.Claim{
		claim("role", "admin"), claim("sub", "alice"), nil, claim("sub", "alias"), claim("auth_time", int64(7)),
		claim("sid", "s1"), claim("amr", "pwd"), claim("amr", "otp"), claim("acr", "high"),
		claim("Role", "upper"), claim("role", "reader"), claim("email", "a@b.example"), claim("act", act), claim("", "unnamed"),
	}
	always := []any{"sub", "alice", "sub", "alias", "auth_time", int64(7), "amr", "pwd", "amr", "otp", "acr", "high"}
	for name, tc := range map[string]struct {
		granted      granted
		wantAccess   []any
		wantIdentity []any
	}{
		"nothing registered": {wantAccess: always, wantIdentity: always},
		"api resource and scope register the same claim": {
			granted:      granted{api: []string{"role", "role", "", "missing"}, apiScope: []string{"role"}},
			wantAccess:   []any{"role", "admin", "sub", "alice", "sub", "alias", "auth_time", int64(7), "amr", "pwd", "amr", "otp", "acr", "high", "role", "reader"},
			wantIdentity: always,
		},
		"api scope alone": {
			granted:      granted{apiScope: []string{"act"}},
			wantAccess:   append(slices.Clone(always), "act", act),
			wantIdentity: always,
		},
		"identity resource": {
			granted:      granted{identity: []string{"email"}},
			wantAccess:   always,
			wantIdentity: append(slices.Clone(always), "email", "a@b.example"),
		},
		"sid is never selected": {
			granted:      granted{identity: []string{"sid"}, api: []string{"sid"}},
			wantAccess:   always,
			wantIdentity: always,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := slices.Clone(subject)
			require.Equal(t, tc.wantAccess, values(ForAccessToken(subject, tc.granted.result())))
			require.Equal(t, tc.wantIdentity, values(ForIdentityToken(subject, tc.granted.result())))
			require.Equal(t, before, subject)
		})
	}
}

func TestServerClaimsAreNotRegistrable(t *testing.T) {
	t.Parallel()

	for _, name := range serverNames {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := granted{identity: []string{name}, api: []string{name}, apiScope: []string{name}}.result()
			subject := []*claims.Claim{claim(name, "forged"), claim("sub", "alice")}
			require.Equal(t, []any{"sub", "alice"}, values(ForAccessToken(subject, g)))
			require.Equal(t, []any{"sub", "alice"}, values(ForIdentityToken(subject, g)))
		})
	}
}

func TestSelectionWithoutResources(t *testing.T) {
	t.Parallel()

	subject := []*claims.Claim{claim("sub", "alice"), claim("email", "a@b.example")}
	for name, resources := range map[string]*validators_models.ResourceValidationResult{
		"nil result":    nil,
		"nil resources": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, []any{"sub", "alice"}, values(ForAccessToken(subject, resources)))
			require.Equal(t, []any{"sub", "alice"}, values(ForIdentityToken(subject, resources)))
			require.Empty(t, ForAccessToken(nil, resources))
		})
	}
}

func TestWithoutServerClaimsAndNil(t *testing.T) {
	t.Parallel()

	list := []*claims.Claim{nil, claim("email", "e"), claim("sid", "s1")}
	for _, name := range serverNames {
		list = append(list, claim(name, "forged"))
	}
	require.Equal(t, []any{"email", "e"}, values(WithoutServerClaims(list)))
	require.Len(t, WithoutNil(list), len(list)-1)
}

func TestWithSessionIdKeepsTheOrder(t *testing.T) {
	t.Parallel()

	role, sid, sub, other := claim("role", "admin"), claim("sid", "s1"), claim("sub", "alice"), claim("department", "x")
	subject := []*claims.Claim{role, nil, sid, claim("email", "dropped"), sub}
	require.Equal(t, []*claims.Claim{role, sid, sub}, WithSessionId([]*claims.Claim{role, sub}, subject))
	require.Equal(t, []*claims.Claim{sid, other, sub}, WithSessionId([]*claims.Claim{other, sub}, subject), "claims not taken from the subject follow it")
	require.Equal(t, []*claims.Claim{role}, WithSessionId([]*claims.Claim{role}, nil))
}

func TestCopiesShareNoMapOrSlice(t *testing.T) {
	t.Parallel()

	build := func() []*claims.Claim {
		return []*claims.Claim{
			claim("plain", "x"), claim("nil", nil), claim("nil map", map[string]any(nil)), claim("nil list", []string(nil)),
			claim("map", map[string]any{"none": nil, "list": []any{map[string][]int{"ids": {1, 2}}}}),
		}
	}
	list := build()
	copies := Copies(append([]*claims.Claim{nil}, list...))
	require.Equal(t, list, copies)

	copies[0].Value = "changed"
	nested := copies[4].Value.(map[string]any)
	nested["list"].([]any)[0].(map[string][]int)["ids"][0] = 9
	nested["none"] = "changed"
	require.Equal(t, build(), list)
}

func TestReissuableComparesValuesAsJSON(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		saved, released any
		want            bool
	}{
		"int and float":                  {saved: float64(5), released: int64(5), want: true},
		"number spellings":               {saved: json.Number("1.50e1"), released: 15, want: true},
		"small number":                   {saved: json.Number("5e-3"), released: 0.005, want: true},
		"large float and its digits":     {saved: 1e21, released: json.Number("1000000000000000000000"), want: true},
		"negative zero":                  {saved: json.Number("-0.0"), released: 0, want: true},
		"sign":                           {saved: -5, released: 5},
		"magnitude":                      {saved: 5, released: 50},
		"neighbouring large integers":    {saved: float64(1 << 53), released: int64(1<<53 + 1)},
		"neighbours beyond the exponent": {saved: json.Number("1e99999999999999999999"), released: json.Number("1e99999999999999999998")},
		"list types":                     {saved: []any{"a"}, released: []string{"a"}, want: true},
		"list length":                    {saved: []any{"a"}, released: []string{"a", "a"}},
		"nested large integers":          {saved: map[string]any{"id": []any{float64(1 << 53)}}, released: map[string]any{"id": []int64{1<<53 + 1}}},
		"map keys":                       {saved: map[string]any{"a": nil}, released: map[string]any{"b": nil}},
		"no JSON":                        {saved: "x", released: func() {}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			saved := []*claims.Claim{claim("value", tc.saved)}
			got := Reissuable(saved, []*claims.Claim{claim("other", tc.saved), claim("value", tc.released)})
			if !tc.want {
				require.Empty(t, got)
				return
			}
			require.Equal(t, saved, got)
		})
	}

	foreign := claims.NewClaim(claims.WithClaimType("value"), claims.WithClaimValue(int64(5)), claims.WithClaimIssuer("https://other.example"))
	require.Empty(t, Reissuable([]*claims.Claim{claim("value", float64(5))}, []*claims.Claim{foreign}), "another issuer")
}

func TestReissuable(t *testing.T) {
	t.Parallel()

	saved := []*claims.Claim{
		claim("role", "admin"), claim("sub", "alice"), claim("sub", "alias"), nil, claim("sid", "s1"), claim("auth_time", int64(7)),
		claim("acr", "high"), claim("amr", "pwd"), claim("client_id", "web"), claim("scope", "a"), claim("scope", "b"),
		claim("email", "e"), claim("role", "reader"), claim("act", map[string]any{"sub": "service"}),
	}
	for _, name := range serverNames {
		if name != "client_id" && name != "scope" {
			saved = append(saved, claim(name, "forged"))
		}
	}
	released := []*claims.Claim{
		nil, claim("role", "reader"), claim("role", "admin"), claim("role", "added"), claim("email", "changed"),
		claim("sub", "mallory"), claim("iss", "forged"), claim("act", map[string]any{"sub": "service"}),
	}
	before := slices.Clone(saved)
	require.Equal(t, []any{
		"role", "admin", "sub", "alice", "sub", "alias", "sid", "s1", "auth_time", int64(7), "acr", "high", "amr", "pwd",
		"client_id", "web", "scope", "a", "scope", "b", "role", "reader", "act", map[string]any{"sub": "service"},
	}, values(Reissuable(saved, released)))
	require.Equal(t, before, saved)
}

func TestClientMayName(t *testing.T) {
	t.Parallel()

	reserved := append([]string{"sub", "auth_time", "acr", "amr", "sid", "active", "username", "token_type", "act", "may_act"}, serverNames...)
	for _, name := range reserved {
		for _, written := range []string{name, strings.ToUpper(name), strings.ToUpper(name[:1]) + name[1:]} {
			require.False(t, ClientMayName(written), written)
		}
	}
	// The long s is another case of s to encoding/json.
	require.False(t, ClientMayName(string(rune(0x17f))+"ub"))
	require.False(t, ClientMayName(""))
	for _, name := range []string{"tier", "Role", "client_sub", "subject", "actor"} {
		require.True(t, ClientMayName(name), name)
	}
}
