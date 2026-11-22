// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxErrorBodyBytes bounds how much of an unparseable body is echoed back in an
// error. The body is provider-controlled text; quoting it wholesale would make
// the error unbounded.
const maxErrorBodyBytes = 256

// maxResponseBytes bounds how much of a response is read at all. The endpoint
// is external and its response size is not a contract: a client timeout bounds
// how long a body may take to arrive but not how large it may grow, so a
// trickled or oversized body would otherwise be an unbounded allocation.
const maxResponseBytes = 1 << 20

// exchangeResponse merges the success fields and the failure fields, because
// the provider returns both shapes under HTTP 200 and only the presence of a
// non-zero errcode distinguishes them.
type exchangeResponse struct {
	AccessToken string     `json:"access_token"`
	ExpiresIn   int        `json:"expires_in"`
	OpenID      string     `json:"openid"`
	UnionID     string     `json:"unionid"`
	Scope       string     `json:"scope"`
	ErrCode     vendorCode `json:"errcode"`
	ErrMsg      string     `json:"errmsg"`
}

// vendorErrorResponse is the fallback shape tried when exchangeResponse does
// not decode. It reads only the failure fields, so a type drift elsewhere in
// the payload cannot turn an explicit refusal into a malformed response. The
// message is held raw because its type is not guaranteed either; a message
// that is not a string is dropped rather than allowed to fail the decode.
type vendorErrorResponse struct {
	ErrCode vendorCode      `json:"errcode"`
	ErrMsg  json.RawMessage `json:"errmsg"`
}

// vendorCode is the provider's return code. The provider documents it as a
// JSON integer, but that form is only documented, not verified, so a string
// carrying an integer is tolerated defensively: refusing to decode it would
// downgrade an explicit refusal into a malformed response. Both forms are
// accepted; JSON null counts as absent.
//
// Anything else — a fraction, an exponent, an out-of-range value, a signed or
// zero-padded zero, an empty string, an object or array — fails the decode, so
// the exchange can never be read as a success from a code it did not
// understand.
type vendorCode int

// UnmarshalJSON implements json.Unmarshaler.
func (c *vendorCode) UnmarshalJSON(data []byte) error {
	text := string(data)
	if text == "null" {
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		var unquoted string
		if err := json.Unmarshal(data, &unquoted); err != nil {
			return err
		}
		text = unquoted
	}

	parsed, err := parseVendorCode(text)
	if err != nil {
		return err
	}
	*c = vendorCode(parsed)
	return nil
}

// parseVendorCode accepts only a plain base-10 integer: an optional leading
// minus sign followed by digits, with no leading zeros. Zero is accepted only
// as the literal "0", because zero is the one value that lets an identity be
// issued and nothing that merely evaluates to it is trusted to mean it.
func parseVendorCode(text string) (int, error) {
	digits := strings.TrimPrefix(text, "-")
	if digits == "" || (len(digits) > 1 && digits[0] == '0') ||
		(digits == "0" && text != "0") {
		return 0, fmt.Errorf("wechatverify: errcode %q is not an integer", text)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("wechatverify: errcode %q is not an integer", text)
		}
	}
	// strconv.Atoi does the conversion itself and rejects a value that does
	// not fit in an int.
	return strconv.Atoi(text)
}

// Verify exchanges code for a verified identity.
func (v *verifier) Verify(ctx context.Context, code string) (*VerifiedIdentity, error) {
	// An empty code cannot succeed. Refusing it here keeps the secret off the
	// wire and spares the shared rate limit a request whose outcome is
	// already known, matching the closed posture NewVerifier takes towards
	// missing credentials.
	if code == "" {
		return nil, fmt.Errorf("%w: authorization code is empty", ErrInvalidCredential)
	}

	query := url.Values{}
	query.Set("appid", v.appID)
	query.Set("secret", v.appSecret)
	query.Set("code", code)
	query.Set("grant_type", "authorization_code")

	requestURL := v.endpoint + "?" + query.Encode()

	// The request URL carries both the secret and the user's one-time code,
	// and the code stays replayable until it expires. Every piece of text
	// below that could quote the URL or an echo of it passes through this
	// redactor, built for this exchange's own values.
	redact := newRedactor(v.appSecret, code).apply

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		// No exchange took place, so this is a configuration fault rather
		// than anything the provider said. The URL carries the secret, so the
		// construction error's own text cannot be surfaced verbatim.
		return nil, fmt.Errorf("%w: cannot build exchange request: %s",
			ErrUnavailable, redact(err.Error()))
	}

	resp, err := v.client.Do(req)
	if err != nil {
		// A context failure is reported before anything else, because its
		// sentinel is what lets a caller tell its own abort apart from an
		// upstream fault. These errors carry no URL, so they are the one
		// transport failure that can be wrapped rather than flattened.
		switch {
		case errors.Is(err, context.Canceled):
			// The caller withdrew the request. Retrying is not merely
			// unhelpful here, it contradicts the instruction.
			return nil, fmt.Errorf("%w: exchange aborted by caller", context.Canceled)
		case errors.Is(err, context.DeadlineExceeded):
			return nil, fmt.Errorf("%w: %w", ErrRetryable, context.DeadlineExceeded)
		}

		// Any other transport failure returns a *url.Error whose message
		// embeds the full request URL — secret and code included. It is
		// redacted and flattened into text here rather than wrapped, so no
		// path can reach the original message.
		return nil, fmt.Errorf("%w: exchange request failed: %s",
			ErrRetryable, redact(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= http.StatusInternalServerError ||
		resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusRequestTimeout {
		// A gateway-level rate limit or timeout is the same transient
		// condition the vendor expresses as errcode 45011 and -1, and is
		// classified the same way.
		return nil, fmt.Errorf("%w: provider returned status %d", ErrRetryable, resp.StatusCode)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("%w: provider returned status %d", ErrMalformedResponse, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read exchange response: %s",
			ErrRetryable, redact(err.Error()))
	}

	// The provider serves this payload as text/plain, so the content type is
	// deliberately not consulted.
	var parsed exchangeResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		// A field drifting type somewhere in the payload must not hide an
		// explicit refusal, so the failure fields are tried on their own.
		// This path can only ever refuse: a zero or absent code here is a
		// response whose shape is not understood, never a success.
		var fallback vendorErrorResponse
		if json.Unmarshal(body, &fallback) == nil && fallback.ErrCode != 0 {
			var msg string
			_ = json.Unmarshal(fallback.ErrMsg, &msg)
			return nil, newVendorError(int(fallback.ErrCode), msg, redact)
		}

		// Redaction runs before truncation, never after: cutting first can
		// split a sensitive value, and a fragment no longer matches the text
		// being searched for, so the surviving prefix would escape untouched.
		return nil, fmt.Errorf("%w: cannot decode exchange response: %s",
			ErrMalformedResponse, truncate(redact(string(body)), maxErrorBodyBytes))
	}

	if parsed.ErrCode != 0 {
		return nil, newVendorError(int(parsed.ErrCode), parsed.ErrMsg, redact)
	}

	// A successful exchange always carries the per-application identifier.
	// Its absence is refused even when the cross-application identifier is
	// present: a response missing a field the provider always sends is a
	// response whose shape is not understood, and an identity is not issued
	// from one.
	if parsed.OpenID == "" {
		return nil, fmt.Errorf("%w: exchange succeeded without an identifier", ErrMalformedResponse)
	}

	identity := &VerifiedIdentity{
		UnionID: parsed.UnionID,
		OpenID:  parsed.OpenID,
		Scope:   parsed.Scope,
	}
	if parsed.UnionID != "" {
		identity.Subject = parsed.UnionID
		identity.SubjectSource = SubjectFromUnionID
	} else {
		identity.Subject = parsed.OpenID
		identity.SubjectSource = SubjectFromOpenID
	}

	return identity, nil
}

// newVendorError builds the error for a non-zero provider code. The message is
// provider text that reaches the caller, so it is redacted rather than
// trusted.
func newVendorError(code int, msg string, redact func(string) string) *VendorError {
	return &VendorError{
		Code:       code,
		Msg:        redact(msg),
		categories: classifyVendorCode(code),
	}
}

// truncate caps s at n bytes, marking the cut so a reader can tell the text is
// incomplete. The cut is pulled back to a rune boundary, because a body that
// carries non-ASCII text would otherwise leave a partial sequence in an error
// destined for a log or a JSON payload.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}

	cut := s[:n]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.ToValidUTF8(cut, "") + "..."
}
