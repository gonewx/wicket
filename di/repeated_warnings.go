// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"log/slog"
	"strings"
	"sync"
)

// maxRepeatedWarnings is how many different records a repeatedWarnings lets
// through before it stops.
const maxRepeatedWarnings = 100

// repeatedWarnings lets every warning and error through once and leaves the
// lower levels alone. It is for code that anonymous requests reach and that
// logs only what is wrong with the configuration: a failure at run time must
// be logged every time, so it must not go through here. The zero value is
// ready to use.
type repeatedWarnings struct {
	mu     sync.Mutex
	logged map[string]struct{}
}

// once returns a logger that hands every warning and error to logger the first
// time only. Records that differ in the level, the message or an attribute are
// different ones.
func (w *repeatedWarnings) once(logger *slog.Logger) *slog.Logger {
	return slog.New(onceHandler{Handler: logger.Handler(), seen: w})
}

type onceHandler struct {
	slog.Handler
	seen *repeatedWarnings
	// context is the attributes and groups the logger was given.
	context string
}

func (h onceHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Level < slog.LevelWarn {
		return h.Handler.Handle(ctx, record)
	}
	var text strings.Builder
	text.WriteString(record.Level.String() + " " + record.Message + h.context)
	record.Attrs(func(attr slog.Attr) bool {
		text.WriteString("\n" + attr.String())
		return true
	})
	if !h.seen.add(text.String()) {
		return nil
	}
	return h.Handler.Handle(ctx, record)
}

func (h onceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(attrs)
	for _, attr := range attrs {
		h.context += "\n" + attr.String()
	}
	return h
}

func (h onceHandler) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	h.context += "\n" + name + "."
	return h
}

// add reports whether text is new and there is room for it.
func (w *repeatedWarnings) add(text string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, logged := w.logged[text]; logged || len(w.logged) == maxRepeatedWarnings {
		return false
	}
	if w.logged == nil {
		w.logged = map[string]struct{}{}
	}
	w.logged[text] = struct{}{}
	return true
}
