// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/responses"
	responses_impl "github.com/gonewx/wicket/responses/impl"
)

func TestRepeatedWarningsAreBounded(t *testing.T) {
	var warnings repeatedWarnings
	out := &bytes.Buffer{}
	logger := warnings.once(slog.New(slog.NewTextHandler(out, nil)))
	for range 2 {
		for i := range maxRepeatedWarnings + 50 {
			logger.Warn("same message", slog.Int("value", i))
		}
	}
	if got := strings.Count(out.String(), "same message"); got != maxRepeatedWarnings || len(warnings.logged) != maxRepeatedWarnings {
		t.Errorf("%d records logged and %d kept, want %d", got, len(warnings.logged), maxRepeatedWarnings)
	}
}

func TestRepeatedWarningsTellRecordsApart(t *testing.T) {
	var warnings repeatedWarnings
	out := &bytes.Buffer{}
	logger := warnings.once(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return attr
		},
	})))
	for range 2 {
		logger.Info("m")
		logger.Warn("m")
		logger.Error("m")
		logger.With("a", 1).Warn("m")
		logger.With("a", 2).Warn("m")
		logger.WithGroup("g").Warn("m", "a", 1)
	}
	want := "level=INFO msg=m\nlevel=WARN msg=m\nlevel=ERROR msg=m\nlevel=WARN msg=m a=1\nlevel=WARN msg=m a=2\nlevel=WARN msg=m g.a=1\nlevel=INFO msg=m\n"
	if out.String() != want {
		t.Errorf("logged\n%swant\n%s", out, want)
	}
}

// The generator is built a second time, so it must get what the container
// gives it.
func TestDiscoveryGeneratorWithLoggerIsBuiltAsRegistered(t *testing.T) {
	root := accountCreationRoot(t, nil)
	scope := root.CreateScope()
	defer func() { _ = scope.Close() }()
	logger := slog.New(slog.DiscardHandler)
	for place, p := range map[string]godi.Provider{"root": root, "scope": scope} {
		registered := godi.GetRequired[responses.DiscoveryResponseGenerator](p)
		built := discoveryGeneratorWithLogger(p, logger)
		if _, ok := built.(*responses_impl.DiscoveryResponseGenerator); !ok || built == registered {
			t.Fatalf("%s: got %T, want a generator of its own", place, built)
		}
		if got, want := configurationFingerprint(t, built), configurationFingerprint(t, registered); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: built as\n%s\nwant\n%s", place, fmt.Sprint(got), fmt.Sprint(want))
		}
		// The dependencies are of the same types.
		a, b := reflect.ValueOf(built).Elem(), reflect.ValueOf(registered).Elem()
		for i := range a.NumField() {
			if x, y := a.Field(i), b.Field(i); x.Kind() == reflect.Interface && x.Elem().Type() != y.Elem().Type() {
				t.Errorf("%s: %s is a %s, want %s", place, a.Type().Field(i).Name, x.Elem().Type(), y.Elem().Type())
			}
		}
	}
}

func TestDiscoveryGeneratorWithLoggerLeavesOthersAlone(t *testing.T) {
	provider := &mapProvider{services: map[reflect.Type]any{}}
	own := &wiringGenerator{}
	provide[responses.DiscoveryResponseGenerator](provider, own)
	if got := discoveryGeneratorWithLogger(provider, slog.New(slog.DiscardHandler)); got != own {
		t.Errorf("got %v, want the generator of the host", got)
	}
}
