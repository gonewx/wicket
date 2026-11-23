// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"reflect"
	"testing"

	"github.com/gonewx/godi"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/services"
	test_common "github.com/gonewx/wicket/test/common"
)

// hostClockProvider resolves the system clock to the host's and everything
// else from the root.
type hostClockProvider struct {
	godi.Provider
	clock services.SystemClock
}

func (p hostClockProvider) GetService(t reflect.Type) any {
	if t == reflect.TypeFor[services.SystemClock]() {
		return p.clock
	}
	return p.Provider.GetService(t)
}

// heldField reads an unexported field of the struct handler points to.
func heldField(handler any, name string) any {
	field := reflect.ValueOf(handler).Elem().FieldByName(name)
	return reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem().Interface()
}

// The container installs its system clock on the authorize callback handler,
// which judges the age of a consent answer against it.
func TestAuthorizeCallbackHandlerHoldsTheContainerClock(t *testing.T) {
	root, cfg := newAssertionRoot(t)
	cfg.Freeze()

	clock := test_common.NewMockSystemClock()
	provider := hostClockProvider{Provider: root, clock: clock}
	handler := newAuthorizeCallbackHandlerFromProvider(provider)

	if held, ok := heldField(handler, "clock").(*test_common.MockSystemClock); !ok || held != clock {
		t.Fatalf("handler clock = %T %p, want the provider clock %p", heldField(handler, "clock"), heldField(handler, "clock"), clock)
	}
	if held := heldField(handler, "options"); held != godi.GetRequired[*config_options.WicketOptions](root) {
		t.Fatalf("handler options = %p, want the root options", held)
	}
}
