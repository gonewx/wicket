// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package recordcheck

import (
	"fmt"
	"runtime"
	"testing"
)

// Failures runs a case of a conformance suite and returns what it reports,
// without failing t. The self-checks of the suites use it to see whether a
// case rejects a flawed store.
func Failures(t testing.TB, run func(t testing.TB)) []string {
	recorder := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(recorder)
	}()
	<-done
	return recorder.messages
}

type recorder struct {
	testing.TB
	messages []string
}

func (r *recorder) Helper()      {}
func (r *recorder) Failed() bool { return len(r.messages) > 0 }

func (r *recorder) Errorf(format string, args ...any) {
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

func (r *recorder) Error(args ...any) { r.Errorf("%s", fmt.Sprint(args...)) }
func (r *recorder) Fatal(args ...any) { r.Fatalf("%s", fmt.Sprint(args...)) }
