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

// TestRemoteOptionsValidateCallbackPathShape checks that a CallbackPath with
// surrounding white space, without a leading "/" (DW-528), or containing '?',
// '#', '%' or a control character (DW-541) is rejected with an error wrapping
// wicket.ArgumentException, and that Validate leaves the stored value unchanged.
func TestRemoteOptionsValidateCallbackPathShape(t *testing.T) {
	t.Parallel()

	const (
		whitespaceErr = "The CallbackPath option must not have leading or trailing white space. argument_exception"
		prefixErr     = "The CallbackPath option must start with '/'. argument_exception"
		reservedErr   = "The CallbackPath option must not contain '?', '#', '%' or control characters. argument_exception"
	)

	tests := map[string]struct {
		callbackPath string
		wantErr      string
	}{
		"accepts valid path":                  {callbackPath: "/cb"},
		"rejects leading white space":         {callbackPath: " /cb", wantErr: whitespaceErr},
		"rejects trailing white space":        {callbackPath: "/cb\n", wantErr: whitespaceErr},
		"rejects missing leading slash":       {callbackPath: "cb", wantErr: prefixErr},
		"accepts root path":                   {callbackPath: "/"},
		"accepts double leading slash":        {callbackPath: "//cb"},
		"accepts inner space":                 {callbackPath: "/a b"},
		"accepts non-ASCII path":              {callbackPath: "/回调"},
		"rejects query":                       {callbackPath: "/cb?x=1", wantErr: reservedErr},
		"rejects empty query":                 {callbackPath: "/cb?", wantErr: reservedErr},
		"rejects fragment":                    {callbackPath: "/cb#f", wantErr: reservedErr},
		"rejects percent-encoding":            {callbackPath: "/a%20b", wantErr: reservedErr},
		"rejects trailing percent":            {callbackPath: "/cb%", wantErr: reservedErr},
		"rejects tab":                         {callbackPath: "/a\tb", wantErr: reservedErr},
		"rejects line feed":                   {callbackPath: "/a\nb", wantErr: reservedErr},
		"rejects NUL":                         {callbackPath: "/a\x00b", wantErr: reservedErr},
		"rejects trailing NUL":                {callbackPath: "/cb\x00", wantErr: reservedErr},
		"rejects DEL":                         {callbackPath: "/a\x7fb", wantErr: reservedErr},
		"rejects C1 control":                  {callbackPath: "/a\u0085b", wantErr: reservedErr},
		"missing slash precedes query":        {callbackPath: "cb?x=1", wantErr: prefixErr},
		"trailing white space precedes query": {callbackPath: "/cb?x=1 ", wantErr: whitespaceErr},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			o := NewRemoteOptions()
			o.SetCallbackPath(tc.callbackPath)
			err := o.Validate()

			if got := o.CallbackPath(); got != tc.callbackPath {
				t.Fatalf("stored CallbackPath changed from %q to %q", tc.callbackPath, got)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if err.Error() != tc.wantErr {
				t.Fatalf("expected error %q, got %q", tc.wantErr, err.Error())
			}
			if !errors.Is(err, wicket.ArgumentException) {
				t.Fatalf("expected error wrapping ArgumentException, got %v", err)
			}
			if errors.Is(err, wicket.ArgumentNullException) {
				t.Fatalf("error %v must not wrap ArgumentNullException", err)
			}
		})
	}
}
