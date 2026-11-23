// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"net/http"

	"github.com/gonewx/wicket"
)

// BearerAndDPoPChallengeResult answers a protected resource request that
// may use either the bearer or the DPoP scheme (RFC 9449 section 7.1) with
// both challenges: the WWW-Authenticate field of ProtectedResourceErrorResult
//
//	Bearer realm="wicket", error="<code>"[, error_description="<text>"]
//
// followed by a second field
//
//	DPoP algs="<algorithms>"
//
// carrying no error parameter; the algs parameter is left out when
// Algorithms is empty. Status code and cache headers are those of the
// bearer result, and there is no body.
type BearerAndDPoPChallengeResult struct {
	Bearer *ProtectedResourceErrorResult
	// Algorithms lists the accepted proof signature algorithms.
	Algorithms []string
	// Nonce, when not empty, is sent in the DPoP-Nonce header as the server
	// nonce the next proof has to carry (RFC 9449 section 8).
	Nonce string
}

// NewBearerAndDPoPChallengeResult returns the bearer challenge for err and
// description joined by the DPoP challenge listing algorithms.
func NewBearerAndDPoPChallengeResult(err error, description string, algorithms []string) *BearerAndDPoPChallengeResult {
	return &BearerAndDPoPChallengeResult{
		Bearer:     NewProtectedResourceErrorResult(err, description),
		Algorithms: algorithms,
	}
}

// Execute writes the bearer result with the DPoP challenge appended when
// the status code is written, so the bearer value comes first.
func (r *BearerAndDPoPChallengeResult) Execute(w http.ResponseWriter, req *http.Request) error {
	if r.Nonce != "" {
		w.Header().Set(wicket.DPoPNonceHeaderName, r.Nonce)
	}
	appending := &challengeAppendingWriter{ResponseWriter: w, challenge: dpopChallenge(nil, r.Algorithms)}
	err := r.Bearer.Execute(appending, req)
	appending.appendChallenge()
	return err
}

// challengeAppendingWriter adds one WWW-Authenticate value right before the
// status code is written, after the wrapped result set its own value.
type challengeAppendingWriter struct {
	http.ResponseWriter
	challenge string
	appended  bool
}

func (w *challengeAppendingWriter) appendChallenge() {
	if !w.appended {
		w.appended = true
		w.Header().Add("WWW-Authenticate", w.challenge)
	}
}

func (w *challengeAppendingWriter) WriteHeader(statusCode int) {
	w.appendChallenge()
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *challengeAppendingWriter) Write(body []byte) (int, error) {
	w.appendChallenge()
	return w.ResponseWriter.Write(body)
}

// Unwrap gives http.ResponseController access to the wrapped writer.
func (w *challengeAppendingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
