// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package storeerr redacts the errors of storage ports (DW-614). A store may
// repeat in its own error the handle, session id or user code it was given,
// or its connection details, so an error returned by a storage port is
// redacted where the port is called, before it reaches an exported function
// or method, an HTTP response or a wicket log record:
//
//   - a returned error reads "<op>: <Go type of the store error>" (Wrap) or a
//     fixed text that does not vary with the store error (Fixed), and both
//     unwrap to the store error for errors.Is and errors.As;
//   - a log record carries the Go type of the store error under errorType
//     (Attr), never its text, at the level Level gives it, and the time the
//     caller had waited (Elapsed).
//
// The ports are every interface declared in package storage, session.Store,
// keymgmt.RecordStore and dynamicscheme.ProviderStore. A static gate in this
// package's tests reports every port call whose error is used in any other
// way, unless the call forwards to the same method of the same port or
// carries a //storeerr:allow <reason> comment.
package storeerr

import (
	"errors"
	"fmt"
	"log/slog"
)

// OpError is a store error behind the name of the failed operation. Its text
// names the operation and only the Go type of the store error; when the
// wrapped error is itself redacted by this package (an *OpError or a
// *FixedError), the text names the operation followed by that error's text,
// so that operations nest: Wrap("approve", Wrap("update", err)) reads
// "approve: update: <type>".
type OpError struct {
	op  string
	err error
}

func (e *OpError) Error() string {
	switch inner := e.err.(type) {
	case *OpError:
		return e.op + ": " + inner.Error()
	case *FixedError:
		return e.op + ": " + inner.Error()
	}
	return e.op + ": " + Type(e.err)
}

func (e *OpError) Unwrap() error { return e.err }

// FixedError is a store error behind a fixed text.
type FixedError struct {
	message string
	err     error
}

func (e *FixedError) Error() string { return e.message }

func (e *FixedError) Unwrap() error { return e.err }

// Wrap returns err behind the text "<op>: <Go type of err>" ("<op>: <text
// of err>" when err is already redacted by this package), or nil when err is
// nil. It also suits an error from a host-replaceable service that may carry
// a store error unredacted.
func Wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return &OpError{op: op, err: err}
}

// Fixed returns err behind message, or nil when err is nil.
func Fixed(message string, err error) error {
	if err == nil {
		return nil
	}
	return &FixedError{message: message, err: err}
}

// Type returns the Go type of the store error err as %T formats it. An
// error this package already redacted is looked through, so that a helper
// handed a redacted error still names the store's own type.
func Type(err error) string {
	for {
		switch e := err.(type) {
		case *OpError:
			err = e.err
		case *FixedError:
			err = e.err
		default:
			return fmt.Sprintf("%T", err)
		}
	}
}

// Attr returns the errorType log attribute naming the Go type of the store
// error err, as Type does.
func Attr(err error) slog.Attr { return slog.String("errorType", Type(err)) }

// ErrorAttr returns the log attribute describing err, an error that may hold
// a store error redacted by this package somewhere in its chain: errorType
// naming the store error's Go type when it does, and error with the text of
// err otherwise. It is meant for errors from other code (a helper, a
// host-replaceable service); a store error itself is logged with Attr.
func ErrorAttr(err error) slog.Attr {
	var op *OpError
	if errors.As(err, &op) {
		return Attr(op)
	}
	var fixed *FixedError
	if errors.As(err, &fixed) {
		return Attr(fixed)
	}
	return slog.String("error", err.Error())
}
