// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package recordcheck

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/claims"
)

type kind string

type inner struct {
	Name  string
	Count int
}

type Embedded struct{ Binding string }

type record struct {
	hidden  []string
	Text    string
	Kind    kind
	Flag    bool
	Number  int
	At      time.Time
	Until   *time.Time
	Limit   *int
	Scopes  []string
	Data    []byte
	Pairs   map[string]string
	Parts   []*inner
	Named   map[string]*inner
	Claims  []*claims.Claim
	Subject *claims.ClaimsPrincipal
	Embedded
}

func claim(claimType string, value any) *claims.Claim {
	return claims.NewClaim(claims.WithClaimType(claimType), claims.WithClaimValue(value))
}

func principal(list ...*claims.Claim) *claims.ClaimsPrincipal {
	return claims.NewClaimsPrincipal(claims.WithClaimsPrincipalIdentity(claims.NewClaimsIdentity(claims.WithClaims(list))))
}

func full() *record {
	at := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	limit := 7
	return &record{
		hidden: []string{"a", "b"}, Text: "text", Kind: "kind", Flag: true, Number: 3, At: at, Until: &at, Limit: &limit,
		Scopes: []string{"a", "b", "b"}, Data: []byte("data"), Pairs: map[string]string{"a": "1"},
		Parts:    []*inner{{Name: "p", Count: 1}},
		Named:    map[string]*inner{"": {Name: "n", Count: 2}},
		Claims:   []*claims.Claim{claim("scope", "a"), claim("scope", "b"), claim("cnf", map[string]any{"jkt": "x"}), claim("level", int64(5))},
		Subject:  principal(claim("sub", "alice"), claim("level", int64(5))),
		Embedded: Embedded{Binding: "binding"},
	}
}

func TestDifferencesAcceptsWhatACorrectStoreReturns(t *testing.T) {
	t.Parallel()

	got := full()
	zone := time.FixedZone("store", 5*3600+1800)
	until := got.Until.In(zone)
	got.At, got.Until = got.At.In(zone), &until
	got.Scopes = []string{"b", "a", "b"}
	got.Claims = []*claims.Claim{claim("level", float64(5)), claim("cnf", map[string]string{"jkt": "x"}), claim("scope", "b"), claim("scope", "a")}
	got.Claims[0].Issuer, got.Claims[0].ValueType = "", "integer"
	got.Subject = principal(claim("level", float64(5)), claim("sub", "alice"))
	require.Empty(t, Differences(full(), got))

	empty := &record{Scopes: []string{}, Data: []byte{}, Pairs: map[string]string{}, Claims: []*claims.Claim{}, Subject: principal()}
	require.Empty(t, Differences(&record{}, empty))
	require.Empty(t, Differences(empty, &record{}))
}

func TestDifferencesReportsEveryField(t *testing.T) {
	t.Parallel()

	require.Contains(t, Fields(full()), "Binding")
	require.NotContains(t, Fields(full()), "Embedded")
	for _, name := range Fields(full()) {
		got := full()
		if name == "hidden" {
			got.hidden = nil
		} else {
			Reset(got, name, &record{})
		}
		require.Len(t, Differences(full(), got), max(1, map[string]int{"Claims": 4, "Subject": 2}[name]), name)
		require.NotEmpty(t, Differences(full(), got, name), name)
		require.Contains(t, Differences(full(), got)[0], name)
		require.Empty(t, Differences(got, got), name)
	}
	require.Equal(t, []string{"the record is nil"}, Differences(full(), (*record)(nil)))
	require.Panics(t, func() { Differences(full(), full(), "Missing") })
}

func TestDifferencesReportsChangedValues(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*record){
		"Until":                func(r *record) { later := r.Until.Add(time.Second); r.Until = &later },
		"Scopes":               func(r *record) { r.Scopes = []string{"a", "b"} },
		`Pairs["b"]`:           func(r *record) { r.Pairs["b"] = "2" },
		`Pairs["a"]`:           func(r *record) { r.Pairs["a"] = "2" },
		"Parts[0].Count":       func(r *record) { r.Parts[0].Count = 0 },
		`Named[""].Name`:       func(r *record) { r.Named[""].Name = "" },
		"Claims has":           func(r *record) { r.Claims = append(r.Claims, claim("scope", "a")) },
		"want the claim [cnf":  func(r *record) { r.Claims[2] = claim("cnf", `{"jkt":"x"}`) },
		"want the claim [leve": func(r *record) { r.Claims[3] = claim("level", "5") },
	} {
		got := full()
		change(got)
		found := Differences(full(), got)
		require.NotEmpty(t, found, name)
		require.Contains(t, found[0], name)
	}
}

func TestOrderedDifferences(t *testing.T) {
	t.Parallel()

	got := full()
	require.Empty(t, OrderedDifferences(full(), got))
	got.hidden = []string{"b", "a"}
	require.Empty(t, Differences(full(), got))
	require.Len(t, OrderedDifferences(full(), got), 1)
}

func TestUnset(t *testing.T) {
	t.Parallel()

	require.Empty(t, Unset(full(), &record{}))
	require.Equal(t, Fields(full()), Unset(&record{}, &record{}))

	partial := full()
	partial.Number = 0
	partial.Parts = append(partial.Parts, &inner{Name: "second"}, nil)
	partial.Named["other"] = &inner{Count: 1}
	require.Equal(t, []string{"Number", "Parts[1].Count", "Parts[2]", `Named["other"].Name`}, Unset(partial, &record{}))
	require.Equal(t, []string{"Text"}, Unset(full(), &record{Text: "text"}))
}

// A field of a kind the package does not know must not pass unnoticed.
func TestUnknownKindsDiffer(t *testing.T) {
	t.Parallel()

	type odd struct{ Any any }
	require.Len(t, Differences(&odd{Any: 1}, &odd{Any: 1}), 1)
	require.Empty(t, Differences(&odd{}, &odd{}))
	require.Equal(t, []string{"Any"}, Unset(&odd{}, &odd{}))
}

func TestFailures(t *testing.T) {
	t.Parallel()

	require.Empty(t, Failures(t, func(testing.TB) {}))
	require.Equal(t, []string{"first 1", "second", "last"}, Failures(t, func(t testing.TB) {
		t.Errorf("first %d", 1)
		t.Error("second")
		if t.Failed() {
			t.Fatal("last")
		}
		t.Errorf("not reached")
	}))
}
