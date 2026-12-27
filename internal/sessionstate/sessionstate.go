// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package sessionstate produces what a relying party and the check session page
// compare to notice that the session at the provider changed: the session_state
// value of an authorization response, the browser state in a cookie the script
// of the page reads, and that script.
package sessionstate

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"strings"
)

// saltBytes is the length of the random value in session_state before it is
// written as hexadecimal text.
const saltBytes = 16

//go:embed check_session.js
var script string

// Script is the script of the check session page. It repeats the computation
// of New and has to change together with it.
func Script() string { return script }

// LoggableID returns the part of a session id that may be logged: its first
// characters, enough to find the records of a session but not to use it. An id
// so short that nothing would be left out yields nothing.
func LoggableID(sessionID string) string {
	const n = 6
	if len(sessionID) <= n {
		return ""
	}
	return sessionID[:n]
}

// BrowserState is the value of the state cookie for a session. It differs
// between sessions and does not disclose the session id.
func BrowserState(sessionID string) string {
	return digest("wicket browser state v1\n" + sessionID)
}

// New returns a session_state value for the client and the page at redirectURI,
// or "" when there is none: the origin of that page cannot be told, or no
// random value is available.
func New(clientID, redirectURI, sessionID string) string {
	return newValue(rand.Reader, clientID, redirectURI, sessionID)
}

func newValue(random io.Reader, clientID, redirectURI, sessionID string) string {
	origin := originOf(redirectURI)
	if origin == "" {
		return ""
	}
	var raw [saltBytes]byte
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		return ""
	}
	// The page hashes the salt as the text it receives, so its text is hashed
	// here as well.
	salt := hex.EncodeToString(raw[:])
	return digest(clientID+" "+origin+" "+BrowserState(sessionID)+" "+salt) + "." + salt
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// originOf returns the origin a browser reports for a page at the URI, or ""
// when the URI has no host or one that browsers spell in another way.
func originOf(uri string) string {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	for _, char := range []byte(host) {
		if char >= 0x80 {
			return ""
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	scheme, port := strings.ToLower(parsed.Scheme), parsed.Port()
	if port == "" || scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}
