// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package wechatverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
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
	AccessToken  string     `json:"access_token"`
	ExpiresIn    lenientInt `json:"expires_in"`
	RefreshToken string     `json:"refresh_token"`
	OpenID       string     `json:"openid"`
	UnionID      string     `json:"unionid"`
	Scope        string     `json:"scope"`
	ErrCode      vendorCode `json:"errcode"`
	ErrMsg       string     `json:"errmsg"`
}

// refreshResponse is the renewal counterpart of exchangeResponse.
type refreshResponse struct {
	AccessToken  string     `json:"access_token"`
	ExpiresIn    lenientInt `json:"expires_in"`
	RefreshToken string     `json:"refresh_token"`
	OpenID       string     `json:"openid"`
	Scope        string     `json:"scope"`
	ErrCode      vendorCode `json:"errcode"`
	ErrMsg       string     `json:"errmsg"`
}

// userInfoResponse is the profile counterpart of exchangeResponse.
type userInfoResponse struct {
	OpenID     string     `json:"openid"`
	UnionID    string     `json:"unionid"`
	Nickname   string     `json:"nickname"`
	Sex        lenientInt `json:"sex"`
	Province   string     `json:"province"`
	City       string     `json:"city"`
	Country    string     `json:"country"`
	HeadImgURL string     `json:"headimgurl"`
	Privilege  []string   `json:"privilege"`
	ErrCode    vendorCode `json:"errcode"`
	ErrMsg     string     `json:"errmsg"`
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

// lenientInt is an informational integer field whose type the provider is not
// trusted to keep: a JSON integer and a string holding one are both read, with
// the same strict syntax parseVendorCode applies. Unlike vendorCode, nothing
// is decided on this value, so anything else — null, a fraction, an exponent,
// a padded or out-of-range number, an object — is read as 0 instead of failing
// the decode. A drifting lifetime or gender code must not cost the caller a
// successful login.
type lenientInt int

// UnmarshalJSON implements json.Unmarshaler. It never fails.
func (n *lenientInt) UnmarshalJSON(data []byte) error {
	*n = 0
	text := string(data)
	if strings.HasPrefix(text, `"`) {
		var unquoted string
		if json.Unmarshal(data, &unquoted) != nil {
			return nil
		}
		text = unquoted
	}
	if parsed, err := parseVendorCode(text); err == nil {
		*n = lenientInt(parsed)
	}
	return nil
}

// expiresAt turns a stated lifetime into an absolute expiry measured from
// when the response arrived. A lifetime outside 1..math.MaxInt32 seconds is
// not usable and yields the zero time, which callers read as "unknown".
func expiresAt(received time.Time, lifetime lenientInt) time.Time {
	if lifetime < 1 || lifetime > math.MaxInt32 {
		return time.Time{}
	}
	return received.Add(time.Duration(lifetime) * time.Second)
}

// tokenBodyMarkers are the key names whose presence in an undecodable body
// suppresses its echo. A body that failed to decode yields no token values to
// redact by, so the only echo that is certain not to leak one is no echo.
var tokenBodyMarkers = []string{"access_token", "refresh_token"}

// tokenBodyWithheld replaces the echo of an undecodable body that may carry a
// token.
const tokenBodyWithheld = "response body withheld: it may carry a token"

// providerCall is one request to the provider. name is the noun its error
// text uses, so the exchange keeps the wording it always had.
type providerCall struct {
	name     string
	endpoint string
	query    url.Values
	// redact strips this call's sensitive values. Every piece of text
	// below that could quote the URL or an echo of it passes through it.
	redact redactor
}

// roundTrip sends c and returns the response body together with the time the
// response arrived. It owns everything the three calls share: the request
// construction, the transport and context classification, the status
// classification and the bounded read.
func (v *verifier) roundTrip(ctx context.Context, c providerCall) ([]byte, time.Time, error) {
	requestURL := c.endpoint + "?" + c.query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		// No request took place, so this is a configuration fault rather
		// than anything the provider said. The URL carries sensitive
		// values, so the construction error's own text cannot be surfaced
		// verbatim.
		return nil, time.Time{}, fmt.Errorf("%w: cannot build %s request: %s",
			ErrUnavailable, c.name, c.redact.apply(err.Error()))
	}

	resp, err := v.client.Do(req)
	if err != nil {
		if ctxErr := contextFailure(ctx, err, c); ctxErr != nil {
			return nil, time.Time{}, ctxErr
		}

		// Any other transport failure returns a *url.Error whose message
		// embeds the full request URL — every sensitive value included. It
		// is redacted and flattened into text here rather than wrapped, so
		// no path can reach the original message.
		return nil, time.Time{}, fmt.Errorf("%w: %s request failed: %s",
			ErrRetryable, c.name, c.redact.apply(err.Error()))
	}
	received := time.Now()
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= http.StatusInternalServerError ||
		resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusRequestTimeout {
		// A gateway-level rate limit or timeout is the same transient
		// condition the vendor expresses as errcode 45011 and -1, and is
		// classified the same way.
		return nil, time.Time{}, fmt.Errorf("%w: provider returned status %d",
			ErrRetryable, resp.StatusCode)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, time.Time{}, fmt.Errorf("%w: provider returned status %d",
			ErrMalformedResponse, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		if ctxErr := contextFailure(ctx, err, c); ctxErr != nil {
			return nil, time.Time{}, ctxErr
		}
		return nil, time.Time{}, fmt.Errorf("%w: cannot read %s response: %s",
			ErrRetryable, c.name, c.redact.apply(err.Error()))
	}
	return body, received, nil
}

// contextFailure returns the error for a request or a read of its response that
// a context or timeout ended, and nil if err has another cause. Its sentinel is
// what lets a caller tell its own abort apart from an upstream fault, so it is
// looked for before anything else. ctx is asked first, because err holds the
// cause given to a context instead of its sentinel; err alone tells of a timeout
// of the client. The result carries no text of err, which may quote the URL.
func contextFailure(ctx context.Context, err error, c providerCall) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	switch {
	case errors.Is(err, context.Canceled):
		// The caller withdrew the request. Retrying is not merely
		// unhelpful here, it contradicts the instruction.
		return fmt.Errorf("%w: %s aborted by caller", context.Canceled, c.name)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", ErrRetryable, context.DeadlineExceeded)
	default:
		return nil
	}
}

// decodeResponse decodes body into target. The provider serves its payloads
// as text/plain, so the content type is deliberately not consulted.
func decodeResponse(body []byte, target any, c providerCall) error {
	if json.Unmarshal(body, target) == nil {
		return nil
	}

	// A field drifting type somewhere in the payload must not hide an
	// explicit refusal, so the failure fields are tried on their own. This
	// path can only ever refuse: a zero or absent code here is a response
	// whose shape is not understood, never a success.
	var fallback vendorErrorResponse
	if json.Unmarshal(body, &fallback) == nil && fallback.ErrCode != 0 {
		var msg string
		_ = json.Unmarshal(fallback.ErrMsg, &msg)
		return newVendorError(int(fallback.ErrCode), msg, c.redact.apply)
	}

	return fmt.Errorf("%w: cannot decode %s response: %s",
		ErrMalformedResponse, c.name, bodyEcho(body, c.redact))
}

// bodyEcho is the part of an undecodable body an error may quote. Redaction
// runs before truncation, never after: cutting first can split a sensitive
// value, and a fragment no longer matches the text being searched for, so the
// surviving prefix would escape untouched.
func bodyEcho(body []byte, redact redactor) string {
	text := string(body)
	for _, marker := range tokenBodyMarkers {
		if strings.Contains(text, marker) {
			return tokenBodyWithheld
		}
	}
	return truncate(redact.withProtected(tokenFieldValues(body)...).apply(text), maxErrorBodyBytes)
}

// tokenFieldValues returns the values of the body's top-level token fields.
// The literal marker check misses the keys encoding/json would still match:
// it compares field names case-insensitively and unescapes them, so
// "ACCESS_TOKEN" and "\u0061ccess_token" name the same field. A string value
// is returned both unquoted and as it is written in the body, since the two
// differ when the value carries an escape; any other value is returned as
// written.
func tokenFieldValues(body []byte) []string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	var values []string
	for key, raw := range fields {
		if !slices.ContainsFunc(tokenBodyMarkers, func(marker string) bool {
			return strings.EqualFold(key, marker)
		}) {
			continue
		}
		values = append(values, string(raw))
		var unquoted string
		if json.Unmarshal(raw, &unquoted) == nil {
			values = append(values, unquoted)
		}
	}
	return values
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
	query.Set("secret", *v.appSecret)
	query.Set("code", code)
	query.Set("grant_type", "authorization_code")

	// The request URL carries both the secret and the user's one-time code,
	// and the code stays replayable until it expires. The code is chosen by
	// whoever calls the consumer's login endpoint, so it is stripped but not
	// protected; see redactor.
	call := providerCall{
		name:     "exchange",
		endpoint: v.endpoint,
		query:    query,
		redact:   newRedactor(*v.appSecret, code),
	}

	body, received, err := v.roundTrip(ctx, call)
	if err != nil {
		return nil, err
	}

	var parsed exchangeResponse
	if err := decodeResponse(body, &parsed, call); err != nil {
		return nil, err
	}

	if parsed.ErrCode != 0 {
		return nil, newVendorError(int(parsed.ErrCode), parsed.ErrMsg, call.redact.apply)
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
		UnionID:      parsed.UnionID,
		OpenID:       parsed.OpenID,
		Scope:        parsed.Scope,
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		ExpiresAt:    expiresAt(received, parsed.ExpiresIn),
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

// Refresh renews an access token with refreshToken.
func (v *verifier) Refresh(ctx context.Context, refreshToken string) (*RefreshedToken, error) {
	if refreshToken == "" {
		return nil, fmt.Errorf("%w: refresh token is empty", ErrInvalidCredential)
	}

	query := url.Values{}
	query.Set("appid", v.appID)
	query.Set("grant_type", "refresh_token")
	query.Set("refresh_token", refreshToken)

	// The refresh token is long-lived and is what the request URL carries.
	// It is protected alongside the secret, which this request does not
	// send but which is never trusted not to come back in an echo.
	call := providerCall{
		name:     "refresh",
		endpoint: v.refreshEndpoint,
		query:    query,
		redact:   newProtectedRedactor(*v.appSecret, refreshToken),
	}

	body, received, err := v.roundTrip(ctx, call)
	if err != nil {
		return nil, err
	}

	var parsed refreshResponse
	if err := decodeResponse(body, &parsed, call); err != nil {
		return nil, err
	}

	if parsed.ErrCode != 0 {
		return nil, newVendorError(int(parsed.ErrCode), parsed.ErrMsg, call.redact.apply)
	}
	if parsed.AccessToken == "" {
		return nil, fmt.Errorf("%w: refresh succeeded without an access token", ErrMalformedResponse)
	}

	return &RefreshedToken{
		AccessToken:  parsed.AccessToken,
		RefreshToken: parsed.RefreshToken,
		ExpiresAt:    expiresAt(received, parsed.ExpiresIn),
		OpenID:       parsed.OpenID,
		Scope:        parsed.Scope,
	}, nil
}

// UserInfo reads the profile of openid with accessToken.
func (v *verifier) UserInfo(ctx context.Context, accessToken, openid string) (*UserProfile, error) {
	if accessToken == "" {
		return nil, fmt.Errorf("%w: access token is empty", ErrInvalidCredential)
	}
	if openid == "" {
		return nil, fmt.Errorf("%w: openid is empty", ErrInvalidCredential)
	}

	query := url.Values{}
	query.Set("access_token", accessToken)
	query.Set("openid", openid)

	call := providerCall{
		name:     "userinfo",
		endpoint: v.userInfoEndpoint,
		query:    query,
		redact:   newProtectedRedactor(*v.appSecret, accessToken),
	}

	body, _, err := v.roundTrip(ctx, call)
	if err != nil {
		return nil, err
	}

	var parsed userInfoResponse
	if err := decodeResponse(body, &parsed, call); err != nil {
		return nil, err
	}

	if parsed.ErrCode != 0 {
		return nil, newVendorError(int(parsed.ErrCode), parsed.ErrMsg, call.redact.apply)
	}

	// A profile is only attributed to the user it was asked for. A response
	// without the identifier, or with another one, is not understood.
	if parsed.OpenID == "" {
		return nil, fmt.Errorf("%w: userinfo succeeded without an identifier", ErrMalformedResponse)
	}
	if parsed.OpenID != openid {
		return nil, fmt.Errorf("%w: userinfo returned a profile for another identifier",
			ErrMalformedResponse)
	}

	return &UserProfile{
		OpenID:     parsed.OpenID,
		UnionID:    parsed.UnionID,
		Nickname:   parsed.Nickname,
		Sex:        int(parsed.Sex),
		Province:   parsed.Province,
		City:       parsed.City,
		Country:    parsed.Country,
		HeadImgURL: parsed.HeadImgURL,
		Privilege:  parsed.Privilege,
	}, nil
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
