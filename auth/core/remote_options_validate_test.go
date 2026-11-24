// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"errors"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
)

// TestRemoteOptionsValidateBlankCallbackPath checks that an empty and a
// whitespace-only CallbackPath are rejected at the same place with the same
// message wrapping wicket.ArgumentNullException (DW-488).
func TestRemoteOptionsValidateBlankCallbackPath(t *testing.T) {
	t.Parallel()

	const wantPrefix = "The CallbackPath option must be provided. "

	validate := func(callbackPath string) error {
		o := NewRemoteOptions()
		o.SetCallbackPath(callbackPath)
		return o.Validate()
	}

	emptyErr := validate("")
	if emptyErr == nil {
		t.Fatal("expected validation error for empty CallbackPath, got nil")
	}

	for _, cbp := range []string{"", "   ", "\t", " \t\n "} {
		err := validate(cbp)
		if err == nil {
			t.Fatalf("CallbackPath %q: expected validation error, got nil", cbp)
		}
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Fatalf("CallbackPath %q: unexpected error %q", cbp, err.Error())
		}
		if !errors.Is(err, wicket.ArgumentNullException) {
			t.Fatalf("CallbackPath %q: expected error wrapping ArgumentNullException, got %v", cbp, err)
		}
		if err.Error() != emptyErr.Error() {
			t.Fatalf("CallbackPath %q: message %q differs from empty-string message %q", cbp, err.Error(), emptyErr.Error())
		}
	}
}

func TestRemoteOptionsValidateAcceptsCallbackPath(t *testing.T) {
	t.Parallel()

	o := NewRemoteOptions()
	o.SetCallbackPath("/cb")
	if err := o.Validate(); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}
