// Copyright (c) Brock Allen & Dominick Baier. All rights reserved.
// Licensed under the Apache License, Version 2.0.
// Modifications Copyright 2026 Decker.

package results

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// parseCsp splits a Content-Security-Policy header value into directives,
// keyed by directive name, with the remaining tokens as the directive's
// sources. It tolerates a trailing semicolon, extra whitespace and any
// directive order.
func parseCsp(header string) map[string][]string {
	directives := make(map[string][]string)
	for _, part := range strings.Split(header, ";") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		directives[fields[0]] = append(directives[fields[0]], fields[1:]...)
	}
	return directives
}

// inlineBlockHash extracts the content of the first attribute-less inline
// block for tag (an exact "<script>" or "<style>" start tag) from body and
// returns its CSP hash source ("sha256-" + standard base64 of the SHA-256
// digest). ok is false when no such block is found.
func inlineBlockHash(body string, tag string) (hash string, ok bool) {
	open := "<" + tag + ">"
	closeTag := "</" + tag + ">"

	start := strings.Index(body, open)
	if start < 0 {
		return "", false
	}
	start += len(open)

	end := strings.Index(body[start:], closeTag)
	if end < 0 {
		return "", false
	}

	sum := sha256.Sum256([]byte(body[start : start+end]))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), true
}
