// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package claims

import (
	"encoding/json"
	"reflect"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/internal/exactjson"
)

const DefaultIssuer = "LOCAL AUTHORITY"

const Name = "name"

const (
	NameIdentifier = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"
	GivenName      = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
	Surname        = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"
	Email          = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	DateOfBirth    = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/dateofbirth"
	Gender         = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/gender"
	Locality       = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/locality"
)

type Claim struct {
	Type           string
	Value          any
	ValueType      string
	Issuer         string
	OriginalIssuer string
}

// UnmarshalJSON decodes a claim as encoding/json would, except that Value keeps
// an integer beyond 2^53, also inside lists and objects: such an integer is an
// int64, a uint64 when only that holds it, and otherwise a json.Number. All
// other numbers are float64. A struct that embeds Claim without a field name
// inherits this method, which leaves the other fields of the struct alone.
func (c *Claim) UnmarshalJSON(data []byte) error {
	type plain Claim
	wire := struct {
		*plain
		Value json.RawMessage
	}{plain: (*plain)(c)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Value == nil {
		return nil
	}
	value, err := exactjson.Decode(wire.Value)
	if err != nil {
		return err
	}
	c.Value = value
	return nil
}

type ClaimOption func(*Claim)

func NewClaim(opts ...ClaimOption) *Claim {
	c := &Claim{Issuer: DefaultIssuer, OriginalIssuer: DefaultIssuer}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func WithClaimType(value string) ClaimOption {
	return func(c *Claim) { c.Type = value }
}

func WithClaimValue(value any) ClaimOption {
	return func(c *Claim) { c.Value = value }
}

func WithClaimValueType(value string) ClaimOption {
	return func(c *Claim) { c.ValueType = value }
}

func WithClaimIssuer(value string) ClaimOption {
	return func(c *Claim) { c.Issuer = value }
}

func WithClaimOriginalIssuer(value string) ClaimOption {
	return func(c *Claim) { c.OriginalIssuer = value }
}

type ClaimComparer struct{}

func NewClaimComparer() ClaimComparer {
	return ClaimComparer{}
}

func (ClaimComparer) Equal(a, b *Claim) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Type == b.Type && a.Issuer == b.Issuer && equalValues(a.Value, b.Value)
}

// equalValues compares claim values, by content when one of them is of a kind
// == cannot compare, such as a map or a slice.
func equalValues(a, b any) bool {
	if reflect.ValueOf(a).Comparable() && reflect.ValueOf(b).Comparable() {
		return a == b
	}
	return reflect.DeepEqual(a, b)
}

type ClaimsIdentity struct {
	authenticationType string
	NameClaimType      string
	RoleClaimType      string
	claims             []*Claim
}

// claimsIdentityJSON is the wire shape used by MarshalJSON/UnmarshalJSON.
// The identity's two unexported fields (authenticationType, claims) are
// otherwise invisible to encoding/json, which silently drops them — a
// persistence adapter round-tripping a ClaimsPrincipal would lose every
// claim and the authentication type on the first Store/Get cycle.
type claimsIdentityJSON struct {
	AuthenticationType string   `json:"authenticationType"`
	NameClaimType      string   `json:"nameClaimType"`
	RoleClaimType      string   `json:"roleClaimType"`
	Claims             []*Claim `json:"claims"`
}

// MarshalJSON serializes the identity including its unexported state so the
// model survives a JSON round trip (storage adapters rely on this).
func (i *ClaimsIdentity) MarshalJSON() ([]byte, error) {
	return json.Marshal(claimsIdentityJSON{
		AuthenticationType: i.authenticationType,
		NameClaimType:      i.NameClaimType,
		RoleClaimType:      i.RoleClaimType,
		Claims:             i.claims,
	})
}

// UnmarshalJSON restores an identity from MarshalJSON output. Fields absent
// from the payload (e.g. written by an older codec) remain zero-valued.
func (i *ClaimsIdentity) UnmarshalJSON(data []byte) error {
	var wire claimsIdentityJSON
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	i.authenticationType = wire.AuthenticationType
	i.NameClaimType = wire.NameClaimType
	i.RoleClaimType = wire.RoleClaimType
	i.claims = wire.Claims
	return nil
}

type ClaimsIdentityOption func(*ClaimsIdentity)

func NewClaimsIdentity(opts ...ClaimsIdentityOption) *ClaimsIdentity {
	i := &ClaimsIdentity{}
	for _, opt := range opts {
		opt(i)
	}
	return i
}

func WithAuthenticationType(value string) ClaimsIdentityOption {
	return func(i *ClaimsIdentity) { i.authenticationType = value }
}

func WithNameClaimType(value string) ClaimsIdentityOption {
	return func(i *ClaimsIdentity) { i.NameClaimType = value }
}

func WithRoleClaimType(value string) ClaimsIdentityOption {
	return func(i *ClaimsIdentity) { i.RoleClaimType = value }
}

func WithClaims(claims []*Claim) ClaimsIdentityOption {
	return func(i *ClaimsIdentity) { i.claims = append(i.claims, claims...) }
}

func (i *ClaimsIdentity) AddClaim(claim *Claim) {
	i.claims = append(i.claims, claim)
}

func (i *ClaimsIdentity) Claims() []*Claim {
	if i == nil {
		return nil
	}
	return i.claims
}

func (i *ClaimsIdentity) IsAuthenticated() bool {
	return i != nil && i.authenticationType != ""
}

func (i *ClaimsIdentity) AuthenticationType() string {
	if i == nil {
		return ""
	}
	return i.authenticationType
}

func (i *ClaimsIdentity) Name() string {
	if i == nil {
		return ""
	}
	claimType := i.NameClaimType
	if claimType == "" {
		claimType = "name"
	}
	claim := i.FindFirst(claimType)
	if claim == nil {
		return ""
	}
	value, _ := claim.Value.(string)
	return value
}

func (i *ClaimsIdentity) FindFirst(claimType string) *Claim {
	if i == nil {
		return nil
	}
	for _, claim := range i.claims {
		if claim != nil && claim.Type == claimType {
			return claim
		}
	}
	return nil
}

func (i *ClaimsIdentity) FindAll(claimType string) []*Claim {
	if i == nil {
		return nil
	}
	out := make([]*Claim, 0)
	for _, claim := range i.claims {
		if claim != nil && claim.Type == claimType {
			out = append(out, claim)
		}
	}
	return out
}

func (i *ClaimsIdentity) Clone() *ClaimsIdentity {
	if i == nil {
		return nil
	}
	cloned := &ClaimsIdentity{
		authenticationType: i.authenticationType,
		NameClaimType:      i.NameClaimType,
		RoleClaimType:      i.RoleClaimType,
	}
	for _, c := range i.claims {
		cloned.claims = append(cloned.claims, &Claim{
			Type:           c.Type,
			Value:          c.Value,
			ValueType:      c.ValueType,
			Issuer:         c.Issuer,
			OriginalIssuer: c.OriginalIssuer,
		})
	}
	return cloned
}

func (i *ClaimsIdentity) TryRemoveClaim(claim *Claim) bool {
	if i == nil || claim == nil {
		return false
	}
	for idx, c := range i.claims {
		if c == claim {
			i.claims = append(i.claims[:idx], i.claims[idx+1:]...)
			return true
		}
	}
	return false
}

type ClaimsPrincipal struct {
	Identities []*ClaimsIdentity
}

type ClaimsPrincipalOption func(*ClaimsPrincipal)

func NewClaimsPrincipal(opts ...ClaimsPrincipalOption) *ClaimsPrincipal {
	p := &ClaimsPrincipal{}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func ClaimsPrincipalAnonymous() *ClaimsPrincipal {
	return NewClaimsPrincipal()
}

func WithClaimsPrincipalIdentity(identity *ClaimsIdentity) ClaimsPrincipalOption {
	return func(p *ClaimsPrincipal) {
		if identity != nil {
			p.Identities = append(p.Identities, identity)
		}
	}
}

func (p *ClaimsPrincipal) Claims() []*Claim {
	if p == nil {
		return nil
	}
	claims := make([]*Claim, 0)
	for _, identity := range p.Identities {
		claims = append(claims, identity.Claims()...)
	}
	return claims
}

func (p *ClaimsPrincipal) Identity() wicket.Identity {
	if p == nil || len(p.Identities) == 0 {
		return nil
	}
	return p.Identities[0]
}

func (p *ClaimsPrincipal) FindFirst(claimType string) *Claim {
	if p == nil {
		return nil
	}
	for _, identity := range p.Identities {
		if claim := identity.FindFirst(claimType); claim != nil {
			return claim
		}
	}
	return nil
}

func (p *ClaimsPrincipal) FindAll(claimType string) []*Claim {
	if p == nil {
		return nil
	}
	out := make([]*Claim, 0)
	for _, identity := range p.Identities {
		out = append(out, identity.FindAll(claimType)...)
	}
	return out
}
