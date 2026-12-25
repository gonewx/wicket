// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gonewx/wicket/internal/backchannel"
)

// maxTokenResponseBytes bounds the body read of a token response.
const maxTokenResponseBytes = 1 << 20

// minCredentialLength is the shortest value looked for in the text of an
// error. Shorter values occur in ordinary text by chance.
const minCredentialLength = 8

// ErrBackchannelResponseTooLarge reports a token response over 1 MiB.
var ErrBackchannelResponseTooLarge = errors.New("oauth: the token response is too large")

// publicParameters are the request parameters that hold no credential.
var publicParameters = []string{"client_id", "redirect_uri", "grant_type", "fields", "scope"}

// errorCodePattern matches the error codes that are passed on.
var errorCodePattern = regexp.MustCompile(`\A[A-Za-z0-9_.-]{1,64}\z`)

// SendBackchannel sends request to an external provider through client. The
// request ends when ctx does.
//
// Redirects are not followed: the redirect is the response, without its
// Location. client is not changed, and its CheckRedirect is not called.
//
// An error does not quote the address of the request. When its text would hold
// a credential the request carries, in a parameter of the address, a form
// field or the Authorization header, a fixed text and the type of the error
// take its place, and only context.Canceled and context.DeadlineExceeded can
// still be matched. The same holds for errors from reading or closing the body
// of the response.
func SendBackchannel(ctx context.Context, client *http.Client, request *http.Request) (*http.Response, error) {
	response, err := backchannel.NoRedirects(client).Do(request.WithContext(ctx))
	if err != nil {
		return nil, credentialsOf(request).clean(err)
	}
	// The transport may keep the response: change a copy.
	received := *response
	received.Body = cleanBody{response.Body, credentialsOf(request)}
	return &received, nil
}

// cleanBody is a response body whose errors hold no address or credential.
type cleanBody struct {
	io.ReadCloser
	sent credentials
}

func (b cleanBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = b.sent.clean(err)
	}
	return n, err
}

func (b cleanBody) Close() error {
	if err := b.ReadCloser.Close(); err != nil {
		return b.sent.clean(err)
	}
	return nil
}

// sendTokenRequest sends a token request. The response it returns holds what
// the caller may read, pass on and log: the body of a success, and of a
// failure the status and the error code.
func sendTokenRequest(ctx context.Context, client *http.Client, request *http.Request) (*http.Response, error) {
	response, err := SendBackchannel(ctx, client, request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	sent := credentialsOf(request)
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTokenResponseBytes+1))
	tooLarge := len(body) > maxTokenResponseBytes
	if response.StatusCode < 200 || response.StatusCode > 299 {
		reported := []byte(nil)
		if code := errorCode(body, sent); err == nil && !tooLarge && code != "" {
			reported = []byte(`{"error":"` + code + `"}`)
		}
		return reducedResponse(response.StatusCode, reported), nil
	}
	if err != nil {
		return nil, err
	}
	if tooLarge {
		return nil, ErrBackchannelResponseTooLarge
	}
	return reducedResponse(response.StatusCode, body), nil
}

// reducedResponse is a response of nothing but a status and a body. The
// reason phrase is the registered one, not the one of the provider.
func reducedResponse(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Status:        strings.TrimSpace(strconv.Itoa(status) + " " + http.StatusText(status)),
		Header:        http.Header{},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

// errorCode reads the error code of a failed token request (RFC 6749, section
// 5.2). It is empty when there is none that can be passed on.
func errorCode(body []byte, sent credentials) string {
	var answer map[string]json.RawMessage
	var code string
	if json.Unmarshal(body, &answer) != nil || json.Unmarshal(answer["error"], &code) != nil {
		return ""
	}
	if !errorCodePattern.MatchString(code) || sent.in(code) {
		return ""
	}
	return code
}

// credentials are the values of a request that must not be passed on, in all
// the ways they may be written.
type credentials struct {
	values []string
	// unknown is set when the request holds a form that cannot be read.
	unknown bool
}

func credentialsOf(request *http.Request) credentials {
	var c credentials
	c.addParameters(request.URL.RawQuery)
	if password, ok := request.URL.User.Password(); ok {
		c.add(password)
	}

	authorization := strings.TrimSpace(request.Header.Get("Authorization"))
	if _, credential, found := strings.Cut(authorization, " "); found {
		authorization = strings.TrimSpace(credential)
	}
	c.add(authorization)
	if _, password, ok := request.BasicAuth(); ok {
		c.add(password)
	}

	if request.Body == nil || request.Body == http.NoBody ||
		!strings.HasPrefix(strings.ToLower(request.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		return c
	}
	if request.GetBody == nil {
		c.unknown = true
		return c
	}
	body, err := request.GetBody()
	if err != nil {
		c.unknown = true
		return c
	}
	defer body.Close()
	form, err := io.ReadAll(body)
	c.unknown = err != nil
	c.addParameters(string(form))
	return c
}

// addParameters adds the values of a query string or form.
func (c *credentials) addParameters(encoded string) {
	for pair := range strings.SplitSeq(encoded, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if slices.Contains(publicParameters, name) {
			continue
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			c.add(decoded, value)
		} else {
			c.add(value)
		}
	}
}

// add adds value and the ways it may be written.
func (c *credentials) add(value string, forms ...string) {
	if len(value) < minCredentialLength {
		return
	}
	c.values = append(c.values, value, url.QueryEscape(value), url.PathEscape(value))
	c.values = append(c.values, forms...)
}

func (c credentials) in(text string) bool {
	return c.unknown || slices.ContainsFunc(c.values, func(value string) bool { return strings.Contains(text, value) })
}

// clean returns err without the address http.Client puts around it, or a fixed
// text when err still holds an address or a credential.
func (c credentials) clean(err error) error {
	for {
		wrapped, ok := err.(*url.Error)
		if !ok {
			break
		}
		err = wrapped.Err
	}
	var addressed *url.Error
	if !errors.As(err, &addressed) && !c.in(err.Error()) {
		return err
	}
	hidden := &hiddenError{kind: fmt.Sprintf("%T", err)}
	var timeout interface{ Timeout() bool }
	hidden.timeout = errors.As(err, &timeout) && timeout.Timeout()
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, cause) {
			hidden.causes = append(hidden.causes, cause)
		}
	}
	return hidden
}

// hiddenError stands for an error whose text must not be passed on.
type hiddenError struct {
	kind    string
	timeout bool
	causes  []error
}

func (e *hiddenError) Error() string   { return "backchannel request failed (" + e.kind + ")" }
func (e *hiddenError) Unwrap() []error { return e.causes }
func (e *hiddenError) Timeout() bool   { return e.timeout }
