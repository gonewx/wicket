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

// TestRemoteOptionsValidateCallbackPathShape checks that Validate rejects, with an
// error wrapping wicket.ArgumentException, a CallbackPath that has surrounding
// white space or no leading "/" (DW-528), contains '?', '#', '%' or a control
// character (DW-541), contains ';' or is not valid UTF-8 (DW-549), or contains
// '\' or a "." or ".." path segment (DW-550), and that it leaves the stored value
// unchanged.
func TestRemoteOptionsValidateCallbackPathShape(t *testing.T) {
	t.Parallel()

	const (
		whitespaceErr = "The CallbackPath option must not have leading or trailing white space. argument_exception"
		prefixErr     = "The CallbackPath option must start with '/'. argument_exception"
		reservedErr   = "The CallbackPath option must not contain '?', '#', '%' or control characters. argument_exception"
		semicolonErr  = "The CallbackPath option must not contain ';'. argument_exception"
		utf8Err       = "The CallbackPath option must be valid UTF-8. argument_exception"
		backslashErr  = `The CallbackPath option must not contain '\'. argument_exception`
		dotSegmentErr = "The CallbackPath option must not contain a '.' or '..' path segment. argument_exception"
	)

	tests := map[string]struct {
		callbackPath string
		wantErr      string
	}{
		"accepts valid path":                        {callbackPath: "/cb"},
		"rejects leading white space":               {callbackPath: " /cb", wantErr: whitespaceErr},
		"rejects trailing white space":              {callbackPath: "/cb\n", wantErr: whitespaceErr},
		"rejects missing leading slash":             {callbackPath: "cb", wantErr: prefixErr},
		"accepts root path":                         {callbackPath: "/"},
		"accepts double leading slash":              {callbackPath: "//cb"},
		"accepts inner space":                       {callbackPath: "/a b"},
		"accepts non-ASCII path":                    {callbackPath: "/回调"},
		"rejects query":                             {callbackPath: "/cb?x=1", wantErr: reservedErr},
		"rejects empty query":                       {callbackPath: "/cb?", wantErr: reservedErr},
		"rejects fragment":                          {callbackPath: "/cb#f", wantErr: reservedErr},
		"rejects percent-encoding":                  {callbackPath: "/a%20b", wantErr: reservedErr},
		"rejects trailing percent":                  {callbackPath: "/cb%", wantErr: reservedErr},
		"rejects tab":                               {callbackPath: "/a\tb", wantErr: reservedErr},
		"rejects line feed":                         {callbackPath: "/a\nb", wantErr: reservedErr},
		"rejects NUL":                               {callbackPath: "/a\x00b", wantErr: reservedErr},
		"rejects trailing NUL":                      {callbackPath: "/cb\x00", wantErr: reservedErr},
		"rejects DEL":                               {callbackPath: "/a\x7fb", wantErr: reservedErr},
		"rejects C1 control":                        {callbackPath: "/a\u0085b", wantErr: reservedErr},
		"missing slash precedes query":              {callbackPath: "cb?x=1", wantErr: prefixErr},
		"trailing white space precedes query":       {callbackPath: "/cb?x=1 ", wantErr: whitespaceErr},
		"rejects semicolon":                         {callbackPath: "/cb;v", wantErr: semicolonErr},
		"rejects invalid UTF-8":                     {callbackPath: "/cb\xff", wantErr: utf8Err},
		"rejects truncated UTF-8":                   {callbackPath: "/cb\xe5\x9b", wantErr: utf8Err},
		"accepts U+FFFD":                            {callbackPath: "/cb\uFFFD"},
		"white space precedes semicolon":            {callbackPath: "/cb;v ", wantErr: whitespaceErr},
		"missing slash precedes semicolon":          {callbackPath: "cb;v", wantErr: prefixErr},
		"query precedes semicolon":                  {callbackPath: "/cb;v?x=1", wantErr: reservedErr},
		"control precedes semicolon":                {callbackPath: "/cb;\tv", wantErr: reservedErr},
		"white space precedes invalid UTF-8":        {callbackPath: " /cb\xff", wantErr: whitespaceErr},
		"missing slash precedes invalid UTF8":       {callbackPath: "cb\xff", wantErr: prefixErr},
		"percent precedes invalid UTF-8":            {callbackPath: "/cb\xff%", wantErr: reservedErr},
		"semicolon precedes invalid UTF-8":          {callbackPath: "/cb\xff;v", wantErr: semicolonErr},
		"accepts inner dot":                         {callbackPath: "/a.b"},
		"accepts leading dot name":                  {callbackPath: "/.well-known"},
		"accepts three dots":                        {callbackPath: "/..."},
		"accepts inner double dot":                  {callbackPath: "/a..b"},
		"rejects inner backslash":                   {callbackPath: "/a\\b", wantErr: backslashErr},
		"rejects leading backslash":                 {callbackPath: "/\\cb", wantErr: backslashErr},
		"rejects trailing backslash":                {callbackPath: "/cb\\", wantErr: backslashErr},
		"rejects dot segment |.":                    {callbackPath: "/.", wantErr: dotSegmentErr},
		"rejects dot segment |..":                   {callbackPath: "/..", wantErr: dotSegmentErr},
		"rejects dot segment |.|cb":                 {callbackPath: "/./cb", wantErr: dotSegmentErr},
		"rejects dot segment |a|..|cb":              {callbackPath: "/a/../cb", wantErr: dotSegmentErr},
		"rejects dot segment |cb|.":                 {callbackPath: "/cb/.", wantErr: dotSegmentErr},
		"rejects dot segment |cb|..":                {callbackPath: "/cb/..", wantErr: dotSegmentErr},
		"rejects dot segment |cb|.|":                {callbackPath: "/cb/./", wantErr: dotSegmentErr},
		"rejects dot segment |..|cb":                {callbackPath: "/../cb", wantErr: dotSegmentErr},
		"rejects dot segment |cb|..|":               {callbackPath: "/cb/../", wantErr: dotSegmentErr},
		"accepts trailing dot name":                 {callbackPath: "/cb."},
		"accepts leading double dot name":           {callbackPath: "/..cb"},
		"rejects raw C1 byte":                       {callbackPath: "/a\x85b", wantErr: utf8Err},
		"leading white space precedes backslash":    {callbackPath: " /a\\b", wantErr: whitespaceErr},
		"trailing white space precedes backslash":   {callbackPath: "/a\\b ", wantErr: whitespaceErr},
		"missing slash precedes backslash":          {callbackPath: "a\\b", wantErr: prefixErr},
		"query precedes backslash":                  {callbackPath: "/a\\b?x=1", wantErr: reservedErr},
		"control precedes backslash":                {callbackPath: "/a\\b\tc", wantErr: reservedErr},
		"semicolon precedes backslash":              {callbackPath: "/a\\b;v", wantErr: semicolonErr},
		"invalid UTF-8 precedes backslash":          {callbackPath: "/a\\b\xff", wantErr: utf8Err},
		"leading white space precedes dot segment":  {callbackPath: " /a/../b", wantErr: whitespaceErr},
		"trailing white space precedes dot segment": {callbackPath: "/a/../b ", wantErr: whitespaceErr},
		"missing slash precedes dot segment":        {callbackPath: "a/../b", wantErr: prefixErr},
		"query precedes dot segment":                {callbackPath: "/a/../b?x=1", wantErr: reservedErr},
		"control precedes dot segment":              {callbackPath: "/a/../b\tc", wantErr: reservedErr},
		"semicolon precedes dot segment":            {callbackPath: "/a/../b;v", wantErr: semicolonErr},
		"invalid UTF-8 precedes dot segment":        {callbackPath: "/a/../b\xff", wantErr: utf8Err},
		"backslash precedes dot segment":            {callbackPath: "/../a\\b", wantErr: backslashErr},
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
