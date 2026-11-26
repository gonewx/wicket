// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Category sentinels. Consumers classify a failure with errors.Is and pull the
// vendor detail out with errors.As.
var (
	// ErrInvalidCredential means the supplied code (or the configured
	// application identity) was rejected by the provider. Unknown vendor
	// codes also land here so an unrecognised response can never be mistaken
	// for a transient condition and retried into an accidental success.
	ErrInvalidCredential = errors.New("wechatverify: invalid credential")

	// ErrMisconfigured means the provider rejected this side's own
	// application identity or secret (vendor codes 40013, 40125, 40001).
	// Nothing is wrong with the user's code; the configuration needs an
	// operator. Every error that satisfies ErrMisconfigured also satisfies
	// ErrInvalidCredential, so a consumer that only checks the latter keeps
	// its previous behaviour; test for ErrMisconfigured first to tell the
	// two apart.
	ErrMisconfigured = errors.New("wechatverify: application identity or secret rejected by provider")

	// ErrRetryable means the exchange failed for a condition that may clear
	// on its own: transport failure, upstream 5xx, provider busy or rate
	// limited.
	ErrRetryable = errors.New("wechatverify: retryable failure")

	// ErrMalformedResponse means the exchange completed but the payload did
	// not carry a usable identity.
	ErrMalformedResponse = errors.New("wechatverify: malformed response")

	// ErrUnavailable means the verifier is not configured and cannot serve
	// requests at all.
	ErrUnavailable = errors.New("wechatverify: verifier unavailable")
)

// Vendor return codes recognised by classifyVendorCode. Matching is on the
// integer value, never on the message text — the provider's wording is not a
// stable contract.
const (
	codeSystemBusy       = -1
	codeInvalidAppID     = 40013
	codeInvalidAppSecret = 40125
	codeInvalidCredsPair = 40001
	codeInvalidCode      = 40029
	codeCodeAlreadyUsed  = 40163
	codeMissingCode      = 41008
	codeRateLimited      = 45011

	// Codes the token renewal and profile calls answer with.
	codeInvalidOpenID       = 40003
	codeInvalidRefreshToken = 40030
	codeAccessTokenExpired  = 42001
	codeRefreshTokenExpired = 42002
)

// VendorError carries the provider's raw return code and message alongside its
// category sentinels, so a consumer can branch on the category yet still log or
// surface the original detail.
type VendorError struct {
	// Code is the provider's numeric return code.
	Code int
	// Msg is the provider's message text, redacted. The provider is not
	// expected to echo the application secret back, but this text reaches
	// callers and every such path in this package is redacted rather than
	// trusted.
	Msg string
	// categories are the sentinels this code maps to.
	categories []error
}

func (e *VendorError) Error() string {
	return fmt.Sprintf("wechatverify: provider returned errcode %d: %s", e.Code, e.Msg)
}

// Unwrap exposes the category sentinels so errors.Is(err, ErrInvalidCredential)
// and errors.As(err, &vendorErr) both hold for the same value. A configuration
// code exposes both ErrMisconfigured and ErrInvalidCredential.
//
// Because Unwrap returns a slice, errors.Unwrap(vendorErr) yields nil; use
// errors.Is and errors.As instead.
func (e *VendorError) Unwrap() []error { return slices.Clone(e.categories) }

// classifyVendorCode maps a provider return code onto its category sentinels.
// Unrecognised non-zero codes deliberately fall through to
// ErrInvalidCredential: refusing an ambiguous response is the safe default.
func classifyVendorCode(code int) []error {
	switch code {
	case codeSystemBusy, codeRateLimited:
		return []error{ErrRetryable}
	case codeInvalidAppID, codeInvalidAppSecret, codeInvalidCredsPair:
		// The provider rejected this side's own identity. It is still a
		// refusal, so ErrInvalidCredential holds too, but an operator alert
		// can key on ErrMisconfigured without matching every bad user code.
		return []error{ErrMisconfigured, ErrInvalidCredential}
	case codeInvalidCode, codeCodeAlreadyUsed, codeMissingCode:
		return []error{ErrInvalidCredential}
	case codeInvalidOpenID, codeInvalidRefreshToken, codeAccessTokenExpired, codeRefreshTokenExpired:
		// A token or identifier the caller holds was refused: an expired
		// access token calls for Refresh, an expired or invalid refresh
		// token for a new authorization.
		return []error{ErrInvalidCredential}
	default:
		return []error{ErrInvalidCredential}
	}
}

// redactionPlaceholder replaces a sensitive value wherever it would otherwise
// reach a caller.
const redactionPlaceholder = "[REDACTED]"

// redactor strips sensitive values from text bound for a caller. The request
// URL carries both the application secret and the user's one-time code as
// query parameters, so any text derived from a transport error, a response
// echo, or a struct dump must pass through one before it leaves the package.
//
// Each value is stripped in both the form it was supplied in and the form it
// takes once query-encoded. Those two differ whenever the value contains a
// character the encoder escapes, and it is the encoded form that appears in a
// transport error — matching only the supplied form would let exactly the text
// this type exists to remove pass through untouched.
//
// The secret is protected and the other values are not trusted. The code is
// chosen by whoever calls the consumer's login endpoint, so a code match that
// overlaps a secret match is discarded rather than merged: merging would let
// the placeholder grow past the secret exactly when a guessed code agreed with
// the secret's boundary bytes, and comparing outputs would then confirm the
// guess one character at a time. With overlaps discarded, where the secret's
// placeholder falls never depends on the code. A code match lying wholly
// inside the secret is covered by the secret's placeholder anyway. That
// reasoning is specific to Verify, whose code comes from an untrusted end
// user. Refresh and UserInfo build theirs with newProtectedRedactor instead:
// the token they protect is one the application already holds, not a value an
// outside party chooses, so merging it with the secret confirms nothing the
// caller does not know. Do not reuse that constructor for a value an untrusted
// party supplies alongside the secret.
//
// Every surviving match is located in the original text first, matches that
// overlap or touch are merged into one span, and the text is then written out
// in a single pass with one placeholder per merged span. Because matching only
// ever looks at the original text, a placeholder already written is never
// scanned again, so a value that happens to be a substring of the placeholder
// cannot turn it into garbage.
type redactor struct {
	protected []string
	others    []string
}

// newRedactor builds a redactor that protects secret and also strips others.
// Empty values are ignored.
func newRedactor(secret string, others ...string) redactor {
	return redactor{
		protected: redactionPatterns(secret),
		others:    redactionPatterns(others...),
	}
}

// newProtectedRedactor builds a redactor whose every value is protected:
// each match is kept unconditionally, and matches of different values that
// overlap or touch are merged into one placeholder. Tokens are protected
// rather than merely stripped, because a stripped match that overlaps a
// protected one is discarded and the part of it outside the protected span
// would then be left in clear text. Empty values are ignored.
func newProtectedRedactor(values ...string) redactor {
	return redactor{protected: redactionPatterns(values...)}
}

// withProtected returns a copy of r that also protects values. Empty values
// are ignored.
func (r redactor) withProtected(values ...string) redactor {
	protected := append(slices.Clone(r.protected), redactionPatterns(values...)...)
	slices.Sort(protected)
	return redactor{protected: slices.Compact(protected), others: r.others}
}

// redactionPatterns returns the supplied and query-encoded forms of values,
// without empties or duplicates.
func redactionPatterns(values ...string) []string {
	patterns := make([]string, 0, 2*len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		patterns = append(patterns, value, url.QueryEscape(value))
	}
	slices.Sort(patterns)
	return slices.Compact(patterns)
}

// span is a half-open byte range [start, end) of text to be redacted.
type span struct{ start, end int }

// matchSpans returns every occurrence of every pattern in s, overlapping ones
// included: the search resumes one byte after each match start rather than
// after its end.
func matchSpans(s string, patterns []string) []span {
	var spans []span
	for _, pattern := range patterns {
		for from := 0; from < len(s); {
			idx := strings.Index(s[from:], pattern)
			if idx < 0 {
				break
			}
			start := from + idx
			spans = append(spans, span{start: start, end: start + len(pattern)})
			from = start + 1
		}
	}
	return spans
}

// apply returns s with every sensitive value replaced by the placeholder.
func (r redactor) apply(s string) string {
	spans := matchSpans(s, r.protected)
	secretSpans := slices.Clone(spans)
	for _, candidate := range matchSpans(s, r.others) {
		overlapsSecret := slices.ContainsFunc(secretSpans, func(secret span) bool {
			return candidate.start < secret.end && secret.start < candidate.end
		})
		if !overlapsSecret {
			spans = append(spans, candidate)
		}
	}
	if len(spans) == 0 {
		return s
	}

	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.start, b.start) })

	var out strings.Builder
	out.Grow(len(s))
	written := 0
	current := spans[0]
	flush := func() {
		out.WriteString(s[written:current.start])
		out.WriteString(redactionPlaceholder)
		written = current.end
	}
	for _, next := range spans[1:] {
		if next.start <= current.end {
			current.end = max(current.end, next.end)
			continue
		}
		flush()
		current = next
	}
	flush()
	out.WriteString(s[written:])
	return out.String()
}

// redactValues strips secret and others from s; see redactor.
func redactValues(s, secret string, others ...string) string {
	return newRedactor(secret, others...).apply(s)
}
