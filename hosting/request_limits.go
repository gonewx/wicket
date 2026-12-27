// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package hosting

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/gonewx/godi"
)

// DefaultMaxFormBodyBytes is the size of the largest form an endpoint reads
// while RequestLimits sets no other: 1 MiB.
const DefaultMaxFormBodyBytes = 1 << 20

// RequestLimits limits what the endpoints read of a request. The zero value
// stands for the defaults. The middleware takes it from the scope of the
// request and uses the defaults when there is none.
type RequestLimits struct {
	// MaxFormBodyBytes is the size of the largest body of the media type
	// application/x-www-form-urlencoded. A larger one is answered with status
	// 413 before the client is authenticated. Zero and negative values stand
	// for DefaultMaxFormBodyBytes. net/http reads no form above 10 MiB.
	MaxFormBodyBytes int64
}

// maxFormBodyBytes returns the limit in effect.
func (l *RequestLimits) maxFormBodyBytes() int64 {
	if l == nil || l.MaxFormBodyBytes <= 0 {
		return DefaultMaxFormBodyBytes
	}
	return l.MaxFormBodyBytes
}

// limitForm reads the form in the body of r and puts it back for the handler.
// When the form is larger than the limit of scope it answers with status 413
// and returns false. A body that ends early is the handler's to answer: it
// reads the same bytes and the same error.
func (m *Middleware) limitForm(w http.ResponseWriter, r *http.Request, scope godi.Provider) bool {
	if !hasUnreadForm(r) {
		return true
	}
	limits, _ := godi.Get[*RequestLimits](scope)
	limit := limits.maxFormBodyBytes()
	if r.ContentLength > limit {
		m.refuseForm(w, r)
		return false
	}
	// http.MaxBytesReader has the connection closed instead of reading the rest.
	body := http.MaxBytesReader(w, r.Body, limit)
	read, err := io.ReadAll(body)
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		m.refuseForm(w, r)
		return false
	}
	r.Body = &readForm{Closer: body, read: bytes.NewReader(read), err: err}
	return true
}

// hasUnreadForm reports whether http.Request.ParseForm would read the body of
// r. It decides as ParseForm does, also about invalid media type parameters.
func hasUnreadForm(r *http.Request) bool {
	if r.Body == nil || r.PostForm != nil {
		return false
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		return false
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return mediaType == "application/x-www-form-urlencoded"
}

func (m *Middleware) refuseForm(w http.ResponseWriter, r *http.Request) {
	m.closeLogger().Warn("hosting: request refused: its form is larger than the limit", "method", r.Method, "path", r.URL.Path)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
}

// readForm is a body that was read before, followed by the error reading it
// ended with.
type readForm struct {
	io.Closer
	read *bytes.Reader
	err  error
}

func (b *readForm) Read(p []byte) (int, error) {
	n, err := b.read.Read(p)
	if err == io.EOF && b.err != nil {
		err = b.err
	}
	return n, err
}
