// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package loginreceipt issues and reads the receipt an authorization request
// carries through the login page. The receipt records when the user was sent
// there and who was logged in then, so that the returning request can be told
// from one whose user never logged in.
package loginreceipt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/gonewx/wicket/internal/publickey"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/tokens"
)

const (
	// Parameter is the parameter of the return URL that holds the receipt.
	Parameter = "login_entry_receipt"

	// mediaType tells a receipt from every token of the server.
	mediaType = "login-entry-receipt+jws"

	// lifetime is how long after the entry a receipt is valid.
	lifetime = 30 * time.Minute
)

// What Read found, as logged.
const (
	StateMissing         = "missing"
	StateRepeated        = "repeated"
	StateNotVerified     = "not verified"
	StateOtherParameters = "issued for other parameters"
	StateValid           = "valid"
	StateExpired         = "expired"
)

// Keys is the key material the server signs its tokens with.
type Keys interface {
	GetSigningCredentials(ctx context.Context, allowed []string) (*tokens.SigningCredentials, error)
	GetValidationKeys(ctx context.Context) ([]*models.SecurityKeyInfo, error)
}

// Content is what a receipt records about the entry.
type Content struct {
	// IssuedAt is when the user was sent to the page, in seconds.
	IssuedAt int64
	// PreviousAuthenticationTime is the authentication time of the session
	// there was, or 0 without a session or when the time was unknown.
	PreviousAuthenticationTime int64
	// User is the digest of the user logged in, or "" when nobody was.
	User string
}

// NewContent describes an entry at now by the user subjectId, or by nobody
// when that is empty.
func NewContent(now time.Time, previousAuthenticationTime int64, subjectId string) Content {
	content := Content{IssuedAt: now.Unix(), PreviousAuthenticationTime: previousAuthenticationTime}
	if subjectId != "" {
		content.User = content.digest(subjectId)
	}
	return content
}

// IssuedTo reports whether subjectId was logged in at the entry.
func (c Content) IssuedTo(subjectId string) bool {
	return subjectId != "" && c.User != "" && c.User == c.digest(subjectId)
}

func (c Content) digest(subjectId string) string {
	return digest(strconv.FormatInt(c.IssuedAt, 10) + " " + subjectId)
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// parametersDigest covers every parameter of the return URL but the receipt.
func parametersDigest(parameters url.Values) string {
	covered := make(url.Values, len(parameters))
	for name, values := range parameters {
		if name != Parameter {
			covered[name] = values
		}
	}
	return digest(covered.Encode())
}

type payload struct {
	Issuer   string `json:"iss"`
	IssuedAt int64  `json:"iat"`
	Previous int64  `json:"prior"`
	User     string `json:"user,omitempty"`
	Request  string `json:"request"`
}

// Receipts issues and reads receipts.
type Receipts struct {
	keys       Keys
	processKey []byte
}

// New builds receipts signed with the credential keys selects. A processKey
// replaces keys altogether: receipts are then authenticated with that key and
// no other receipt is accepted.
func New(keys Keys, processKey []byte) *Receipts {
	return &Receipts{keys: keys, processKey: slices.Clone(processKey)}
}

// Issue signs a receipt of issuer for a request that returns with parameters.
// The receipt is verified at once: a credential without a published key fails
// here and not when the user returns.
func (r *Receipts) Issue(ctx context.Context, issuer string, content Content, parameters url.Values) (string, error) {
	body, err := json.Marshal(payload{
		Issuer: issuer, IssuedAt: content.IssuedAt, Previous: content.PreviousAuthenticationTime,
		User: content.User, Request: parametersDigest(parameters),
	})
	if err != nil {
		return "", fmt.Errorf("serialize the login receipt: %w", err)
	}
	algorithm, key, kid, err := r.signingKey(ctx)
	if err != nil {
		return "", err
	}
	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, mediaType); err != nil {
		return "", fmt.Errorf("set the type of the login receipt: %w", err)
	}
	if kid != "" {
		if err := headers.Set(jws.KeyIDKey, kid); err != nil {
			return "", fmt.Errorf("set the key id of the login receipt: %w", err)
		}
	}
	signed, err := jws.Sign(body, jws.WithKey(algorithm, key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", fmt.Errorf("sign the login receipt: %w", err)
	}
	verified, err := r.verify(ctx, string(signed))
	if err != nil {
		return "", err
	}
	if verified == nil {
		return "", errors.New("the key that signs login receipts is not among the published validation keys")
	}
	return string(signed), nil
}

func (r *Receipts) signingKey(ctx context.Context) (jwa.SignatureAlgorithm, any, string, error) {
	if len(r.processKey) > 0 {
		return jwa.HS256(), r.processKey, "", nil
	}
	credential, err := r.keys.GetSigningCredentials(ctx, nil)
	if err != nil {
		return jwa.EmptySignatureAlgorithm(), nil, "", fmt.Errorf("select a credential for the login receipt: %w", err)
	}
	if credential == nil || credential.Key == nil {
		return jwa.EmptySignatureAlgorithm(), nil, "", errors.New("no signing credential for the login receipt")
	}
	algorithm, ok := jwa.LookupSignatureAlgorithm(credential.Algorithm)
	if !ok {
		return jwa.EmptySignatureAlgorithm(), nil, "", fmt.Errorf("unknown algorithm %q of the signing credential", credential.Algorithm)
	}
	return algorithm, credential.Key, credential.Kid, nil
}

// Read judges the receipt among parameters, the parameters a request returned
// with. The content is that of a valid receipt. An error is a failure of the
// server: the keys could not be read.
func (r *Receipts) Read(ctx context.Context, issuer string, parameters url.Values, now time.Time) (Content, string, error) {
	received := parameters[Parameter]
	switch {
	case len(received) == 0:
		return Content{}, StateMissing, nil
	case len(received) > 1:
		return Content{}, StateRepeated, nil
	}
	verified, err := r.verify(ctx, received[0])
	if err != nil {
		return Content{}, "", err
	}
	switch {
	case verified == nil || verified.Issuer != issuer:
		return Content{}, StateNotVerified, nil
	case verified.Request != parametersDigest(parameters):
		return Content{}, StateOtherParameters, nil
	case now.Sub(time.Unix(verified.IssuedAt, 0)) >= lifetime:
		return Content{}, StateExpired, nil
	}
	return Content{IssuedAt: verified.IssuedAt, PreviousAuthenticationTime: verified.Previous, User: verified.User}, StateValid, nil
}

// verify returns the payload of receipt, or nil when it is not one this
// server signed. An error means that the keys could not be read.
func (r *Receipts) verify(ctx context.Context, receipt string) (*payload, error) {
	message, err := jws.Parse([]byte(receipt), jws.WithCompact())
	if err != nil || len(message.Signatures()) != 1 {
		return nil, nil
	}
	if kind, ok := message.Signatures()[0].ProtectedHeaders().Type(); !ok || kind != mediaType {
		return nil, nil
	}
	key, err := r.verificationKey(ctx)
	if err != nil {
		return nil, err
	}
	body, err := jws.Verify([]byte(receipt), key)
	if err != nil {
		return nil, nil
	}
	var content payload
	if err := json.Unmarshal(body, &content); err != nil || content.IssuedAt <= 0 {
		return nil, nil
	}
	return &content, nil
}

func (r *Receipts) verificationKey(ctx context.Context) (jws.VerifyOption, error) {
	if len(r.processKey) > 0 {
		return jws.WithKey(jwa.HS256(), r.processKey), nil
	}
	published, err := r.keys.GetValidationKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the keys that verify login receipts: %w", err)
	}
	set := jwk.NewSet()
	for _, info := range published {
		if info == nil {
			continue
		}
		algorithm, ok := jwa.LookupSignatureAlgorithm(info.SigningAlgorithm)
		if !ok {
			continue
		}
		key, err := publickey.JWK(info)
		if err != nil {
			continue
		}
		if key.Set(jwk.AlgorithmKey, algorithm) == nil {
			// A key that is there already need not be added again.
			_ = set.AddKey(key)
		}
	}
	if set.Len() == 0 {
		return nil, errors.New("no published key verifies login receipts")
	}
	// A host may sign without a key id, or under one its validation keys do
	// not carry; every key of the set is the server's own.
	return jws.WithKeySet(set, jws.WithRequireKid(false)), nil
}
