// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package common

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonewx/wicket/validators"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// TokenVerdict is what becomes of a token.
type TokenVerdict int

const (
	TokenAccepted TokenVerdict = iota
	// TokenWithCrit is refused for the crit header alone.
	TokenWithCrit
	// TokenWithOtherContent is refused because its content is not one JSON
	// object.
	TokenWithOtherContent
	// TokenWithForeignContent holds a token the signer did not sign. The order
	// of the checks decides whether that or the content is the reason.
	TokenWithForeignContent
	// TokenUnverified is refused whatever its form, mostly because no key of
	// the signer verifies it.
	TokenUnverified
)

// Reason is the part of the log that names the reason of the verdict.
func (v TokenVerdict) Reason() string {
	return map[TokenVerdict]string{TokenWithCrit: "crit header", TokenWithOtherContent: "not exactly one JSON object"}[v]
}

// RequireLogged checks that log holds one line with message at INFO, which
// names the reason of the verdict, nothing of token, and no failure. A token that
// is accepted or not verified must not leave such a reason.
func (v TokenVerdict) RequireLogged(t testing.TB, log, message, token string) {
	t.Helper()
	var lines []string
	for line := range strings.Lines(log) {
		if strings.Contains(line, message) {
			lines = append(lines, line)
		}
	}
	if v.Reason() != "" {
		if len(lines) != 1 || !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], v.Reason()) {
			t.Errorf("want one INFO %q for %q:\n%s", message, v.Reason(), log)
		}
	} else if v != TokenWithForeignContent && (strings.Contains(log, TokenWithCrit.Reason()) || strings.Contains(log, TokenWithOtherContent.Reason())) {
		t.Errorf("the log names a form that is not the reason:\n%s", log)
	}
	if strings.Contains(log, "level=ERROR") {
		t.Errorf("a refusal is logged as a failure:\n%s", log)
	}
	for _, segment := range strings.Split(strings.TrimSpace(token), ".") {
		if len(segment) > 40 && strings.Contains(log, segment) {
			t.Errorf("the log holds the token:\n%s", log)
		}
	}
}

// TokenKey signs JWTs written by hand.
type TokenKey struct {
	Private crypto.Signer
	// Algorithm is RS256 or ES256.
	Algorithm string
}

// ServerTokenKey is the key the pipeline signs its tokens with, once it is
// initialized.
func (p *WicketPipeline) ServerTokenKey(t testing.TB) TokenKey {
	t.Helper()
	credential, err := p.SigningCredentialStores[0].GetSigningCredentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return TokenKey{Private: credential.Key.(crypto.Signer), Algorithm: credential.Algorithm}
}

func encodeSegment(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }

func decodeSegment(segment string) string {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// SignAgain writes token once more, unchanged but for its signature.
func (k TokenKey) SignAgain(token string) string {
	segments := strings.Split(token, ".")
	return k.Sign(decodeSegment(segments[0]), decodeSegment(segments[1]))
}

// Sign returns the JWS of header and content as they are.
func (k TokenKey) Sign(header, content string) string {
	input := encodeSegment(header) + "." + encodeSegment(content)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	switch private := k.Private.(type) {
	case *rsa.PrivateKey:
		signed, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
		if err != nil {
			panic(err)
		}
		signature = signed
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			panic(err)
		}
		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	default:
		panic(fmt.Sprintf("no signature with %T", private))
	}
	return input + "." + encodeSegment(string(signature))
}

// SignWith returns token with changes applied to its claims, signed anew under
// the same header.
func (k TokenKey) SignWith(token string, changes map[string]any) string {
	segments := strings.Split(token, ".")
	claims := map[string]any{}
	decoder := json.NewDecoder(strings.NewReader(decodeSegment(segments[1])))
	decoder.UseNumber()
	if err := decoder.Decode(&claims); err != nil {
		panic(err)
	}
	maps.Copy(claims, changes)
	content, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	return k.Sign(decodeSegment(segments[0]), string(content))
}

// strangers are keys nobody has registered.
var strangers = sync.OnceValue(func() (keys struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
}) {
	var err error
	if keys.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if keys.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		panic(err)
	}
	return keys
})

func (k TokenKey) stranger() TokenKey {
	if k.Algorithm == "ES256" {
		return TokenKey{Private: strangers().ec, Algorithm: k.Algorithm}
	}
	return TokenKey{Private: strangers().rsa, Algorithm: k.Algorithm}
}

// TokenForm is a way to write a JWT that two readers may understand
// differently.
type TokenForm struct {
	Name    string
	Verdict TokenVerdict
	write   func(k TokenKey, header, content string) string
}

// Of writes token, which k can sign, in this form.
func (f TokenForm) Of(k TokenKey, token string) string {
	segments := strings.Split(token, ".")
	return f.write(k, decodeSegment(segments[0]), decodeSegment(segments[1]))
}

// withMembers adds members to the JSON object header.
func withMembers(header, members string) string {
	return strings.TrimSuffix(header, "}") + "," + members + "}"
}

// TokenForms are the forms every endpoint that reads a JWT has to agree on.
func TokenForms() []TokenForm {
	const crit = `"crit":["example"]`
	header := func(name string, verdict TokenVerdict, members string) TokenForm {
		return TokenForm{name, verdict, func(k TokenKey, header, content string) string { return k.Sign(withMembers(header, members), content) }}
	}
	content := func(name string, verdict TokenVerdict, change func(k TokenKey, header, content string) string) TokenForm {
		return TokenForm{name, verdict, func(k TokenKey, header, content string) string { return k.Sign(header, change(k, header, content)) }}
	}
	unsigned := func(k TokenKey, header, content string) string {
		return encodeSegment(strings.Replace(header, `"`+k.Algorithm+`"`, `"none"`, 1)) + "." + encodeSegment(content)
	}
	return []TokenForm{
		{"as it is", TokenAccepted, TokenKey.Sign},
		content("white space around the content", TokenAccepted, func(_ TokenKey, _, content string) string { return " \t\r\n" + content + "\r\n " }),
		header("a member named Crit", TokenAccepted, `"Crit":["example"]`),

		header("crit with an unknown extension", TokenWithCrit, crit+`,"example":1`),
		header("crit without its extension", TokenWithCrit, crit),
		header("crit null", TokenWithCrit, `"crit":null`),
		header("crit empty", TokenWithCrit, `"crit":[]`),
		header("crit null, then a list", TokenWithCrit, `"crit":null,`+crit),
		header("crit a list, then null", TokenWithCrit, crit+`,"crit":null`),
		header("crit b64", TokenWithCrit, `"crit":["b64"],"b64":true`),
		header("crit escaped", TokenWithCrit, `"cr\u0069t":["example"]`),

		content("a token inside", TokenWithOtherContent, TokenKey.Sign),
		{"a token inside, declared", TokenWithOtherContent, func(k TokenKey, header, content string) string {
			return k.Sign(withMembers(header, `"cty":"JWT"`), k.Sign(header, content))
		}},
		content("a token with crit inside", TokenWithOtherContent, func(k TokenKey, header, content string) string {
			return k.Sign(withMembers(header, crit), content)
		}),
		content("two objects", TokenWithOtherContent, func(_ TokenKey, _, content string) string { return content + content }),
		content("text after the object", TokenWithOtherContent, func(_ TokenKey, _, content string) string { return content + "x" }),

		header("crit that is a text", TokenUnverified, `"crit":"example"`),
		{"signed by somebody else", TokenUnverified, func(k TokenKey, header, content string) string { return k.stranger().Sign(header, content) }},
		content("a token of somebody else inside", TokenWithForeignContent, func(k TokenKey, header, content string) string { return k.stranger().Sign(header, content) }),
		content("an unsigned token inside", TokenWithForeignContent, func(k TokenKey, header, content string) string { return unsigned(k, header, content) + "." }),
		{"unsigned", TokenUnverified, func(k TokenKey, header, content string) string { return unsigned(k, header, content) + "." }},
		{"unsigned, two segments", TokenUnverified, unsigned},
		{"without a signature", TokenUnverified, func(k TokenKey, header, content string) string {
			token := k.Sign(header, content)
			return token[:strings.LastIndex(token, ".")+1]
		}},
		{"the JSON serialization", TokenUnverified, func(k TokenKey, header, content string) string {
			segments := strings.Split(k.Sign(header, content), ".")
			encoded, err := json.Marshal(map[string]string{"protected": segments[0], "payload": segments[1], "signature": segments[2]})
			if err != nil {
				panic(err)
			}
			return string(encoded)
		}},
	}
}

// WhiteSpace is white space next to a token or within it.
type WhiteSpace struct {
	Name string
	// Break says that it is a line break, Before that it comes first.
	Break, Before bool
	put           func(token string) string
}

// In returns token with the white space.
func (w WhiteSpace) In(token string) string { return w.put(token) }

// WhiteSpaces are the kinds and places of white space the readers of tokens
// treat differently.
func WhiteSpaces() []WhiteSpace {
	var list []WhiteSpace
	for _, space := range []struct{ name, text string }{{"a space", " "}, {"a tab", "\t"}, {"LF", "\n"}, {"CR", "\r"}, {"CRLF", "\r\n"}, {"a no-break space", "\u00a0"}} {
		isBreak := strings.Contains("\r\n", space.text)
		list = append(list,
			WhiteSpace{space.name + " before", isBreak, true, func(token string) string { return space.text + token }},
			WhiteSpace{space.name + " after", isBreak, false, func(token string) string { return token + space.text }})
	}
	return append(list, WhiteSpace{"LF within", true, false, func(token string) string { return token[:4] + "\n" + token[4:] }})
}

// HostTokenValidator is a token validator of the host that counts its calls
// and, when Err is set, answers with it.
type HostTokenValidator struct {
	Err   error
	calls atomic.Int64
}

// Calls returns the number of calls since the last time.
func (v *HostTokenValidator) Calls() int64 { return v.calls.Swap(0) }

func (v *HostTokenValidator) ValidateAccessToken(result *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	v.calls.Add(1)
	if v.Err != nil {
		result.Error = v.Err
	}
	return result
}

func (v *HostTokenValidator) ValidateIdentityToken(result *validators_models.TokenValidationResult) *validators_models.TokenValidationResult {
	return v.ValidateAccessToken(result)
}

// HostTokenValidatorCase is what the host does about tokens.
type HostTokenValidatorCase struct {
	Name string
	// Validator is nil when the host sets none.
	Validator *HostTokenValidator
	// Fails says that the validator cannot decide.
	Fails bool
}

// HostTokenValidatorCases are the cases in which a token has to be refused for
// its form alike.
func HostTokenValidatorCases() []HostTokenValidatorCase {
	return []HostTokenValidatorCase{
		{Name: "no host validator"},
		{Name: "a host validator", Validator: &HostTokenValidator{}},
		{Name: "a host validator that fails", Validator: &HostTokenValidator{Err: validators.ErrUnavailable}, Fails: true},
	}
}

// Configure sets the validator and a log. It must be called before the
// pipeline is initialized.
func (c HostTokenValidatorCase) Configure(p *WicketPipeline) *LogText {
	log := &LogText{}
	cfg := p.Root.ServerConfig()
	cfg.SetLogger(slog.New(slog.NewTextHandler(log, nil)))
	if c.Validator != nil {
		cfg.SetCustomTokenValidator(c.Validator)
	}
	return log
}

// RequireCalls checks how often the validator was asked about one token: once
// about one that is accepted without it, and never about another.
func (c HostTokenValidatorCase) RequireCalls(t testing.TB, name string, accepted bool) {
	t.Helper()
	if c.Validator == nil {
		return
	}
	want := int64(0)
	if accepted {
		want = 1
	}
	if calls := c.Validator.Calls(); calls != want {
		t.Errorf("%s: the host was asked %d times, want %d", name, calls, want)
	}
}

// LogText collects the log of a server while it runs.
type LogText struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *LogText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

// Take returns what was logged since the last time.
func (l *LogText) Take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer l.text.Reset()
	return l.text.String()
}
