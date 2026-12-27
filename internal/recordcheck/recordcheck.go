// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package recordcheck compares records with what a store reads back, field by
// field, for the conformance suites. It walks the fields by reflection, so a
// field added to a model is compared without a change here.
//
// Two records are the same when a correct store may turn one into the other:
// times are compared as instants, an empty slice or map is the same as nil, and
// lists of strings and claims have no order. A claim is its type, its issuer and
// its value written as JSON, whatever Go type holds the value, and a principal
// is its claims. Every other struct is all its fields.
package recordcheck

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/internal/exactjson"
)

type field struct {
	name  string
	value reflect.Value
}

// fieldsOf returns the fields of a struct. Those of an embedded struct take the
// place of the struct itself.
func fieldsOf(value reflect.Value) []field {
	var out []field
	for i := range value.NumField() {
		declared := value.Type().Field(i)
		if declared.Anonymous && declared.Type.Kind() == reflect.Struct {
			out = append(out, fieldsOf(value.Field(i))...)
			continue
		}
		out = append(out, field{name: declared.Name, value: value.Field(i)})
	}
	return out
}

// Fields returns the names of the fields of the struct record points to.
func Fields(record any) []string {
	var names []string
	for _, field := range fieldsOf(reflect.ValueOf(record).Elem()) {
		names = append(names, field.name)
	}
	return names
}

// Differences describes every field in which got differs from want, both
// pointers to the same struct type. It looks at the named fields only, or at
// all fields when none is named.
func Differences(want, got any, names ...string) []string {
	return differences(comparison{}, want, got, names)
}

// OrderedDifferences is Differences for records whose lists of strings have an
// order the store has to keep.
func OrderedDifferences(want, got any, names ...string) []string {
	return differences(comparison{ordered: true}, want, got, names)
}

func differences(c comparison, want, got any, names []string) []string {
	wanted, read := reflect.ValueOf(want).Elem(), reflect.ValueOf(got)
	if read.IsNil() {
		return []string{"the record is nil"}
	}
	fields := fieldsOf(wanted)
	for _, name := range names {
		if !slices.ContainsFunc(fields, func(f field) bool { return f.name == name }) {
			panic(fmt.Sprintf("recordcheck: %T has no field %s", want, name))
		}
	}
	for i, other := range fieldsOf(read.Elem()) {
		if len(names) == 0 || slices.Contains(names, other.name) {
			c.compare(other.name, fields[i].value, other.value)
		}
	}
	return c.found
}

// comparison collects what differs.
type comparison struct {
	ordered bool
	found   []string
}

func (c *comparison) differ(path string, want, got any) {
	c.found = append(c.found, fmt.Sprintf("%s = %v, want %v", path, got, want))
}

func (c *comparison) compare(path string, want, got reflect.Value) {
	if want.CanInterface() {
		switch wanted := want.Interface().(type) {
		case time.Time:
			if read := got.Interface().(time.Time); !read.Equal(wanted) {
				c.differ(path, wanted, read)
			}
			return
		case []*claims.Claim:
			c.compareClaims(path, wanted, got.Interface().([]*claims.Claim))
			return
		case *claims.ClaimsPrincipal:
			c.compareClaims(path, wanted.Claims(), got.Interface().(*claims.ClaimsPrincipal).Claims())
			return
		}
	}
	switch want.Kind() {
	case reflect.Pointer:
		if want.IsNil() || got.IsNil() {
			if want.IsNil() != got.IsNil() {
				c.differ(path, pointed(want), pointed(got))
			}
			return
		}
		c.compare(path, want.Elem(), got.Elem())
	case reflect.Struct:
		others := fieldsOf(got)
		for i, field := range fieldsOf(want) {
			c.compare(path+"."+field.name, field.value, others[i].value)
		}
	case reflect.Slice:
		c.compareSlices(path, want, got)
	case reflect.Map:
		c.compareMaps(path, want, got)
	case reflect.Bool, reflect.String,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		if !want.Equal(got) {
			c.differ(path, want, got)
		}
	default:
		if want.Kind() == reflect.Interface && want.IsNil() && got.IsNil() {
			return
		}
		c.found = append(c.found, fmt.Sprintf("%s: a %s cannot be compared", path, want.Type()))
	}
}

func (c *comparison) compareSlices(path string, want, got reflect.Value) {
	switch want.Type().Elem().Kind() {
	case reflect.Uint8:
		if !bytes.Equal(want.Bytes(), got.Bytes()) {
			c.differ(path, fmt.Sprintf("%q", want.Bytes()), fmt.Sprintf("%q", got.Bytes()))
		}
		return
	case reflect.String:
		wanted, read := texts(want), texts(got)
		if !c.ordered {
			slices.Sort(wanted)
			slices.Sort(read)
		}
		if !slices.Equal(wanted, read) {
			c.differ(path, fmt.Sprintf("%q", wanted), fmt.Sprintf("%q", read))
		}
		return
	}
	if want.Len() != got.Len() {
		c.differ(path, fmt.Sprintf("%d elements", want.Len()), fmt.Sprintf("%d elements", got.Len()))
		return
	}
	for i := range want.Len() {
		c.compare(fmt.Sprintf("%s[%d]", path, i), want.Index(i), got.Index(i))
	}
}

func (c *comparison) compareMaps(path string, want, got reflect.Value) {
	for _, key := range sortedKeys(want) {
		member := fmt.Sprintf("%s[%q]", path, key.String())
		if other := got.MapIndex(key); other.IsValid() {
			c.compare(member, want.MapIndex(key), other)
		} else {
			c.found = append(c.found, member+" is missing")
		}
	}
	for _, key := range sortedKeys(got) {
		if !want.MapIndex(key).IsValid() {
			c.found = append(c.found, fmt.Sprintf("%s[%q] was not stored", path, key.String()))
		}
	}
}

func (c *comparison) compareClaims(path string, want, got []*claims.Claim) {
	left := slices.DeleteFunc(slices.Clone(got), func(claim *claims.Claim) bool { return claim == nil })
	for _, wanted := range want {
		at := slices.IndexFunc(left, func(claim *claims.Claim) bool {
			return claim.Issuer == wanted.Issuer && sameTypeAndValue(claim, wanted)
		})
		if at < 0 {
			c.found = append(c.found, fmt.Sprintf("%s = %s, want the claim %s", path, claimList(got), claimList{wanted}))
			continue
		}
		left = slices.Delete(left, at, at+1)
	}
	if len(left) > 0 {
		c.found = append(c.found, fmt.Sprintf("%s has %s, which was not stored", path, claimList(left)))
	}
}

func sameTypeAndValue(a, b *claims.Claim) bool {
	return a != nil && b != nil && a.Type == b.Type && exactjson.Same(a.Value, b.Value)
}

// ClaimIssuers describes the claims of got that have the type and the value of
// a claim of want, but another issuer. It does not report a claim that is
// missing or that was not stored: Differences does.
func ClaimIssuers(want, got []*claims.Claim) []string {
	missing, left := slices.Clone(want), slices.Clone(got)
	missing = slices.DeleteFunc(missing, func(wanted *claims.Claim) bool {
		at := slices.IndexFunc(left, func(claim *claims.Claim) bool {
			return sameTypeAndValue(claim, wanted) && claim.Issuer == wanted.Issuer
		})
		if at < 0 {
			return false
		}
		left = slices.Delete(left, at, at+1)
		return true
	})
	var out []string
	for _, wanted := range missing {
		at := slices.IndexFunc(left, func(claim *claims.Claim) bool { return sameTypeAndValue(claim, wanted) })
		if at < 0 {
			continue
		}
		out = append(out, fmt.Sprintf("the claim %s=%v has the issuer %q, want %q", wanted.Type, wanted.Value, left[at].Issuer, wanted.Issuer))
		left = slices.Delete(left, at, at+1)
	}
	return out
}

type claimList []*claims.Claim

func (l claimList) String() string {
	parts := make([]string, 0, len(l))
	for _, claim := range l {
		if claim != nil {
			parts = append(parts, fmt.Sprintf("%s=%v (%T, issuer %q)", claim.Type, claim.Value, claim.Value, claim.Issuer))
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// pointed returns what pointer points to, for a message.
func pointed(pointer reflect.Value) any {
	if pointer.IsNil() {
		return "nil"
	}
	return pointer.Elem()
}

func texts(list reflect.Value) []string {
	out := make([]string, 0, list.Len())
	for i := range list.Len() {
		out = append(out, list.Index(i).String())
	}
	return out
}

func sortedKeys(entries reflect.Value) []reflect.Value {
	keys := entries.MapKeys()
	slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
	return keys
}

// Unset returns the fields of record that equal those of defaults, both
// pointers to the same struct type. A test that compares such a field cannot
// tell a store that loses it from one that keeps it. For the structs record
// holds in pointers, lists and maps, the fields that are zero are returned with
// their path.
func Unset(record, defaults any) []string {
	var out []string
	others := fieldsOf(reflect.ValueOf(defaults).Elem())
	for i, field := range fieldsOf(reflect.ValueOf(record).Elem()) {
		out = append(out, unset(field.name, field.value, others[i].value)...)
	}
	return out
}

func unset(path string, value, other reflect.Value) []string {
	if value.Kind() == reflect.Interface {
		if value.IsNil() {
			return []string{path}
		}
		return nil
	}
	var c comparison
	if c.compare(path, value, other); len(c.found) == 0 {
		return []string{path}
	}
	return unsetWithin(path, value)
}

// unsetWithin returns the zero fields of the structs value holds.
func unsetWithin(path string, value reflect.Value) []string {
	if value.CanInterface() {
		switch value.Interface().(type) {
		case time.Time, []*claims.Claim, *claims.ClaimsPrincipal:
			return nil
		}
	}
	var out []string
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() {
			return []string{path}
		}
		return unsetWithin(path, value.Elem())
	case reflect.Struct:
		for _, field := range fieldsOf(value) {
			out = append(out, unset(path+"."+field.name, field.value, reflect.Zero(field.value.Type()))...)
		}
	case reflect.Slice:
		for i := range value.Len() {
			out = append(out, unsetWithin(fmt.Sprintf("%s[%d]", path, i), value.Index(i))...)
		}
	case reflect.Map:
		for _, key := range sortedKeys(value) {
			out = append(out, unsetWithin(fmt.Sprintf("%s[%q]", path, key.String()), value.MapIndex(key))...)
		}
	}
	return out
}

// Reset gives the named field of record the value it has in from, both
// pointers to the same struct type. The self-checks of the suites use it to
// build stores that lose a field.
func Reset(record any, name string, from any) {
	others := fieldsOf(reflect.ValueOf(from).Elem())
	for i, field := range fieldsOf(reflect.ValueOf(record).Elem()) {
		if field.name == name {
			field.value.Set(others[i].value)
			return
		}
	}
	panic(fmt.Sprintf("recordcheck: %T has no field %s", record, name))
}
