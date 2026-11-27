// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storeerr_test

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket/internal/storeerr"
)

type echoingError struct{ handle string }

func (e *echoingError) Error() string { return "store failed for handle " + e.handle }

func TestWrapNamesTheOperationAndTheType(t *testing.T) {
	t.Parallel()
	cause := &echoingError{handle: "handle-0123"}
	err := storeerr.Wrap("load session", cause)
	if got, want := err.Error(), "load session: *storeerr_test.echoingError"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is does not reach the store error")
	}
	var echoed *echoingError
	if !errors.As(err, &echoed) || echoed != cause {
		t.Fatal("errors.As does not reach the store error")
	}
	var op *storeerr.OpError
	if !errors.As(err, &op) {
		t.Fatal("errors.As does not find *OpError")
	}
	if storeerr.Wrap("load session", nil) != nil {
		t.Fatal("Wrap(nil) is not nil")
	}
}

func TestFixedKeepsTheMessage(t *testing.T) {
	t.Parallel()
	cause := &echoingError{handle: "handle-0123"}
	err := storeerr.Fixed("refresh token store read failed", cause)
	if err.Error() != "refresh token store read failed" {
		t.Fatalf("Error() = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Fatal("errors.Is does not reach the store error")
	}
	var fixed *storeerr.FixedError
	if !errors.As(err, &fixed) {
		t.Fatal("errors.As does not find *FixedError")
	}
	if storeerr.Fixed("m", nil) != nil {
		t.Fatal("Fixed(nil) is not nil")
	}
}

func TestTypeLooksThroughRedactedErrors(t *testing.T) {
	t.Parallel()
	cause := &echoingError{handle: "handle-0123"}
	for name, err := range map[string]error{
		"store error": cause,
		"wrapped":     storeerr.Wrap("op", cause),
		"fixed":       storeerr.Fixed("message", cause),
		"nested":      storeerr.Wrap("outer", storeerr.Fixed("message", cause)),
	} {
		if got := storeerr.Type(err); got != "*storeerr_test.echoingError" {
			t.Errorf("%s: Type = %q", name, got)
		}
		attr := storeerr.Attr(err)
		if attr.Key != "errorType" || attr.Value.Kind() != slog.KindString || attr.Value.String() != "*storeerr_test.echoingError" {
			t.Errorf("%s: Attr = %v", name, attr)
		}
		if strings.Contains(storeerr.Wrap("op", err).Error(), cause.handle) {
			t.Errorf("%s: Wrap echoes the handle", name)
		}
	}
	if got := storeerr.Type(nil); got != "<nil>" {
		t.Errorf("Type(nil) = %q", got)
	}
}

func TestWrapNestsRedactedErrors(t *testing.T) {
	t.Parallel()
	cause := &echoingError{handle: "handle-0123"}
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"op in op":       {storeerr.Wrap("approve", storeerr.Wrap("update", cause)), "approve: update: *storeerr_test.echoingError"},
		"fixed in op":    {storeerr.Wrap("approve", storeerr.Fixed("store read failed", cause)), "approve: store read failed"},
		"foreign in op":  {storeerr.Wrap("approve", fmt.Errorf("handle %s: %w", cause.handle, storeerr.Wrap("update", cause))), "approve: *fmt.wrapError"},
		"raw host error": {storeerr.Wrap("approve", cause), "approve: *storeerr_test.echoingError"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%s: Error() = %q, want %q", name, got, tc.want)
		}
		if !errors.Is(tc.err, cause) {
			t.Errorf("%s: errors.Is does not reach the store error", name)
		}
	}
}

func TestErrorAttrNamesTheStoreTypeOfARedactedChain(t *testing.T) {
	t.Parallel()
	cause := &echoingError{handle: "handle-0123"}
	for name, tc := range map[string]struct {
		err       error
		key, want string
	}{
		"wrapped":       {storeerr.Wrap("op", cause), "errorType", "*storeerr_test.echoingError"},
		"fixed further": {fmt.Errorf("outer: %w", storeerr.Fixed("m", cause)), "errorType", "*storeerr_test.echoingError"},
		"other error":   {errors.New("client is disabled"), "error", "client is disabled"},
	} {
		attr := storeerr.ErrorAttr(tc.err)
		if attr.Key != tc.key || attr.Value.String() != tc.want {
			t.Errorf("%s: ErrorAttr = %v, want %s=%s", name, attr, tc.key, tc.want)
		}
	}
}
