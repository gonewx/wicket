// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package storeerrecho provides echo stores for every storage port: a store
// whose failing methods return an error repeating a fixed marker and every
// argument they were given (handles, session ids, user codes, records), as a
// careless store might. The storage error redaction tests (DW-614) drive the
// exported entries through these stores and check that neither the returned
// error nor the captured log carries the marker or an argument, while
// errors.Is still reaches ErrEcho.
//
// Each store has an Inner port taking every call that does not fail (a nil
// Inner returns zero values) and a Fail selecting the failing methods (nil
// fails none; All fails every method).
package storeerrecho

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
)

// Marker opens the text of every echoed error.
const Marker = "STOREERR-ECHO-MARKER"

// ErrEcho is reached by errors.Is from every error an echo store returns.
var ErrEcho = fmt.Errorf("storeerrecho: echoed store failure")

// Error is the error of a failing echo store method. Its text holds Marker,
// the method and every argument except the context.
type Error struct {
	Method string
	Args   []string
}

func (e *Error) Error() string {
	return Marker + " " + e.Method + "(" + strings.Join(e.Args, ", ") + ")"
}

// Is reports whether target is ErrEcho.
func (e *Error) Is(target error) bool { return target == ErrEcho }

func echo(method string, args ...any) error {
	texts := make([]string, 0, len(args))
	for _, arg := range args {
		texts = append(texts, echoText(arg))
	}
	return &Error{Method: method, Args: texts}
}

// echoText renders an argument as a store echoing it would.
func echoText(arg any) string {
	switch v := arg.(type) {
	case string:
		return v
	case []string:
		return strings.Join(v, " ")
	case nil:
		return "<nil>"
	}
	value := reflect.ValueOf(arg)
	for value.Kind() == reflect.Pointer && !value.IsNil() {
		value = value.Elem()
	}
	if value.Kind() == reflect.Pointer && value.IsNil() {
		return "<nil>"
	}
	return fmt.Sprintf("%+v", value.Interface())
}

// Failing selects the methods of a store that fail, by method name.
type Failing func(method string) bool

// All fails every method.
func All(string) bool { return true }

// Only fails the listed methods.
func Only(methods ...string) Failing {
	return func(method string) bool { return slices.Contains(methods, method) }
}

// recorder keeps the methods a store was called with.
type recorder struct {
	mu     sync.Mutex
	calls  []string
	failed []string
}

func (r *recorder) record(method string, fail Failing) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, method)
	if fail != nil && fail(method) {
		r.failed = append(r.failed, method)
		return true
	}
	return false
}

// Called reports whether method was called.
func (r *recorder) Called(method string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.calls, method)
}

// Failed reports the methods that failed, in call order.
func (r *recorder) Failed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.failed)
}

// Leaks returns every text among Marker and secrets that text carries.
func Leaks(text string, secrets ...string) []string {
	var leaks []string
	for _, secret := range append([]string{Marker}, secrets...) {
		if secret != "" && strings.Contains(text, secret) {
			leaks = append(leaks, secret)
		}
	}
	return leaks
}
