// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/validators"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// clientRecordingCIBAValidator forwards to a CIBA request validator and
// records the clients it was called with.
type clientRecordingCIBAValidator struct {
	inner   validators.BackchannelAuthenticationRequestValidator
	clients []*storage_models.Client
}

func (c *clientRecordingCIBAValidator) Validate(ctx context.Context, values url.Values, client *storage_models.Client) *validators_models.BackchannelAuthenticationRequestValidationResult {
	c.clients = append(c.clients, client)
	return c.inner.Validate(ctx, values, client)
}

// signingAlgorithmScene is a CIBA request object scene whose decorator
// records the clients the wrapped validator sees and checks replays, with
// EC keys besides the scene's RSA key.
type signingAlgorithmScene struct {
	*cibaObjectScene
	recording *clientRecordingCIBAValidator
	registry  *recordingRegistry
	p256      *ecdsa.PrivateKey
	p384      *ecdsa.PrivateKey
}

func newSigningAlgorithmScene(t *testing.T) *signingAlgorithmScene {
	t.Helper()
	s := newCIBAObjectScene(t)
	recording := &clientRecordingCIBAValidator{inner: s.counting}
	jwtRequests := NewJwtRequestValidator(s.options, nil, slog.Default())
	jwtRequests.SetAudienceUri(cibaObjectIssuer)
	s.decorated = NewBackchannelAuthenticationRequestObjectValidator(recording, NewAsymmetricRequestObjectValidator(jwtRequests), s.options)
	registry := s.withRegistry(nil, nil)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signingAlgorithmScene{cibaObjectScene: s, recording: recording, registry: registry, p256: p256, p384: p384}
}

// publicSecret registers the public part of key under kid, naming
// algorithm in its alg member when algorithm is not "".
func (s *signingAlgorithmScene) publicSecret(key any, kid, algorithm string) *storage_models.Secret {
	s.t.Helper()
	imported, err := jwk.Import(key)
	if err != nil {
		s.t.Fatal(err)
	}
	public, err := jwk.PublicKeyOf(imported)
	if err != nil {
		s.t.Fatal(err)
	}
	_ = public.Set(jwk.KeyIDKey, kid)
	if algorithm != "" {
		named, ok := jwa.LookupSignatureAlgorithm(algorithm)
		if !ok {
			s.t.Fatalf("unknown algorithm %s", algorithm)
		}
		_ = public.Set(jwk.AlgorithmKey, named)
	}
	return s.jwkSecret(public)
}

// signingClient registers the P-256 key ("ec"), the RSA key ("rsa") and
// algorithm as its request signing algorithm.
func (s *signingAlgorithmScene) signingClient(algorithm string) *storage_models.Client {
	client := newCIBAClient(s.t)
	client.ClientId = cibaObjectClientId
	client.AllowedScopes = []string{wicket.StandardScopesOpenId, "api", "other"}
	client.ClientSecrets = []*storage_models.Secret{
		s.publicSecret(&s.p256.PublicKey, "ec", ""),
		s.publicSecret(&s.rsaKey.PublicKey, "rsa", ""),
	}
	client.BackchannelAuthenticationRequestSigningAlgorithm = algorithm
	return client
}

// signEC signs claims under header with key, hashing with digest; the
// signature is r and s of size bytes each (RFC 7518 section 3.4).
func (s *signingAlgorithmScene) signEC(key *ecdsa.PrivateKey, digest func([]byte) []byte, size int, header, claims map[string]any) string {
	s.t.Helper()
	input := cibaSegment(s.t, header) + "." + cibaSegment(s.t, claims)
	r, sv, err := ecdsa.Sign(rand.Reader, key, digest([]byte(input)))
	if err != nil {
		s.t.Fatal(err)
	}
	signature := make([]byte, 2*size)
	r.FillBytes(signature[:size])
	sv.FillBytes(signature[size:])
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func sha256Digest(input []byte) []byte {
	sum := sha256.Sum256(input)
	return sum[:]
}

func sha384Digest(input []byte) []byte {
	sum := sha512.Sum384(input)
	return sum[:]
}

func (s *signingAlgorithmScene) es256(claims map[string]any) string {
	return s.signEC(s.p256, sha256Digest, 32, map[string]any{"alg": "ES256", "kid": "ec"}, claims)
}

func (s *signingAlgorithmScene) ps256(claims map[string]any) string {
	s.t.Helper()
	input := cibaSegment(s.t, map[string]any{"alg": "PS256", "kid": "rsa"}) + "." + cibaSegment(s.t, claims)
	signature, err := rsa.SignPSS(rand.Reader, s.rsaKey, crypto.SHA256, sha256Digest([]byte(input)), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		s.t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestBackchannelRequestSigningAlgorithmMatchAccepted(t *testing.T) {
	t.Parallel()
	s := newSigningAlgorithmScene(t)
	client := s.signingClient("ES256")
	requestObject := s.es256(s.claims(map[string]any{"scope": "openid other", "login_hint": "carol"}))
	stored := s.stored(s.submit(requestObject, client))
	if !slices.Equal(stored.RequestedScopes, []string{"openid", "other"}) || stored.SubjectId != "carol" {
		t.Fatalf("stored = %#v; want the object's parameters", stored)
	}
	if s.counting.calls != 1 || s.counting.values.Get("login_hint") != "carol" {
		t.Fatalf("inner calls %d with %v; want the object's parameters", s.counting.calls, s.counting.values)
	}
	if len(s.recording.clients) != 1 || s.recording.clients[0] != client {
		t.Fatalf("inner saw %v; want the client as it is", s.recording.clients)
	}
	if len(client.ClientSecrets) != 2 {
		t.Fatalf("client secrets = %d; the client was changed", len(client.ClientSecrets))
	}
	if s.registry.calls() != 1 {
		t.Fatalf("registry calls = %d, want 1", s.registry.calls())
	}
}

func TestBackchannelRequestSigningAlgorithmMismatchRefusedBeforeReplay(t *testing.T) {
	t.Parallel()
	s := newSigningAlgorithmScene(t)
	// A PS256 object is valid for the asymmetric validator and the client's
	// RSA key, but the client registered ES256.
	requestObject := s.ps256(s.claims(map[string]any{"jti": "mismatch"}))
	requireInvalidRequest(t, s.submit(requestObject, s.signingClient("ES256")))
	if s.counting.calls != 0 || s.registry.calls() != 0 {
		t.Fatalf("inner calls %d registry calls %d; want neither", s.counting.calls, s.registry.calls())
	}
	// The jti was not consumed: the same object is accepted for a client
	// that registered PS256.
	s.stored(s.submit(requestObject, s.signingClient("PS256")))
	if s.counting.calls != 1 || s.registry.calls() != 1 {
		t.Fatalf("inner calls %d registry calls %d; want one each", s.counting.calls, s.registry.calls())
	}
}

func TestBackchannelRequestSigningAlgorithmComparedExactly(t *testing.T) {
	t.Parallel()
	s := newSigningAlgorithmScene(t)
	cases := map[string]string{
		"lower case registration": "es256",
		"other EC algorithm":      "ES384",
		"other family":            "RS256",
	}
	for name, registered := range cases {
		t.Run(name, func(t *testing.T) {
			requireInvalidRequest(t, s.submit(s.es256(s.claims(map[string]any{"jti": name})), s.signingClient(registered)))
		})
	}
	if s.counting.calls != 0 || s.registry.calls() != 0 {
		t.Fatalf("inner calls %d registry calls %d; want neither", s.counting.calls, s.registry.calls())
	}
}

func TestBackchannelRequestSigningAlgorithmUnregisteredRefused(t *testing.T) {
	t.Parallel()
	s := newSigningAlgorithmScene(t)
	requestObject := s.signed(s.claims(map[string]any{"jti": "unregistered"}))
	for name, client := range map[string]*storage_models.Client{"scene client": s.client(false), "EC client": s.signingClient("")} {
		client.BackchannelAuthenticationRequestSigningAlgorithm = ""
		t.Run(name, func(t *testing.T) {
			requireInvalidRequest(t, s.submit(requestObject, client))
		})
	}
	if s.counting.calls != 0 || s.registry.calls() != 0 {
		t.Fatalf("inner calls %d registry calls %d; want neither", s.counting.calls, s.registry.calls())
	}
	// The same object is accepted once RS256 is registered.
	s.stored(s.submit(requestObject, s.client(false)))
}

func TestBackchannelRequestSigningAlgorithmWithholdsForeignAlgorithmKeys(t *testing.T) {
	t.Parallel()
	s := newSigningAlgorithmScene(t)
	// The only key is a P-384 key naming ES384; it would verify the ES384
	// signature below whatever the header says.
	client := s.signingClient("ES256")
	client.ClientSecrets = []*storage_models.Secret{s.publicSecret(&s.p384.PublicKey, "ec384", "ES384")}
	requestObject := s.signEC(s.p384, sha384Digest, 48, map[string]any{"alg": "ES256", "kid": "ec384"}, s.claims(nil))
	requireInvalidRequest(t, s.submit(requestObject, client))
	if s.counting.calls != 0 || s.registry.calls() != 0 {
		t.Fatalf("inner calls %d registry calls %d; want neither", s.counting.calls, s.registry.calls())
	}
	if len(client.ClientSecrets) != 1 {
		t.Fatalf("client secrets = %d; the client was changed", len(client.ClientSecrets))
	}
}

func TestBackchannelRequestSigningAlgorithmKeepsKeysNamingIt(t *testing.T) {
	t.Parallel()
	s := newSigningAlgorithmScene(t)
	client := s.signingClient("ES256")
	client.ClientSecrets = []*storage_models.Secret{
		s.publicSecret(&s.p384.PublicKey, "ec384", "ES384"),
		s.publicSecret(&s.p256.PublicKey, "ec", "ES256"),
	}
	s.stored(s.submit(s.es256(s.claims(nil)), client))
}

func TestBackchannelRequestSigningAlgorithmWithoutRequestUnchanged(t *testing.T) {
	t.Parallel()
	for name, registered := range map[string]string{"registered": "ES256", "not registered": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSigningAlgorithmScene(t)
			values := url.Values{"scope": {"openid api"}, "login_hint": {"bob"}}
			stored := s.stored(s.decorated.Validate(context.Background(), values, s.signingClient(registered)))
			if s.counting.calls != 1 || s.counting.values.Encode() != values.Encode() {
				t.Fatalf("inner calls %d with %v; want the form unchanged", s.counting.calls, s.counting.values)
			}
			if stored.SubjectId != "bob" || stored.RequestObject != "" {
				t.Fatalf("stored = %#v", stored)
			}
			flagged := s.signingClient(registered)
			flagged.RequireRequestObject = true
			requireInvalidRequest(t, s.decorated.Validate(context.Background(), values, flagged))
		})
	}
}

// backchannelSigningDeclarations declares signed backchannel
// authentication requests with the given algorithms, nil while they are
// not enabled.
type backchannelSigningDeclarations struct {
	algorithms []string
}

func (backchannelSigningDeclarations) PrivateKeyJwtEnabled() bool { return false }

func (d backchannelSigningDeclarations) BackchannelAuthenticationRequestSigningAlgorithms() []string {
	return d.algorithms
}

func TestClientConfigurationValidatorBackchannelRequestSigningAlgorithmRule(t *testing.T) {
	const notEnabled = "client declares a backchannel authentication request signing algorithm but signed backchannel authentication requests are not enabled"
	const notAccepted = "client declares a backchannel authentication request signing algorithm the server does not accept"
	asymmetric := backchannelSigningDeclarations{algorithms: AsymmetricRequestObjectSigningAlgorithms()}
	profile := backchannelSigningDeclarations{algorithms: HighSecurityProfileSigningAlgorithms()}

	cases := []struct {
		name      string
		features  validators.ClientFeatureDeclarations
		algorithm string
		message   string
	}{
		{"none registered without declarations", nil, "", ""},
		{"none registered while not enabled", backchannelSigningDeclarations{}, "", ""},
		{"none registered while enabled", asymmetric, "", ""},
		{"registered without declarations", nil, "ES256", notEnabled},
		{"registered with declarations lacking the report", &featureDeclarations{}, "ES256", notEnabled},
		{"registered while not enabled", backchannelSigningDeclarations{}, "ES256", notEnabled},
		{"registered while enabled with an empty set", backchannelSigningDeclarations{algorithms: []string{}}, "ES256", notEnabled},
		{"asymmetric RS256", asymmetric, "RS256", ""},
		{"asymmetric ES512", asymmetric, "ES512", ""},
		{"asymmetric HS256", asymmetric, "HS256", notAccepted},
		{"asymmetric none", asymmetric, "none", notAccepted},
		{"asymmetric lower case", asymmetric, "es256", notAccepted},
		{"profile PS256", profile, "PS256", ""},
		{"profile ES256", profile, "ES256", ""},
		{"profile RS256", profile, "RS256", notAccepted},
		{"profile ES384", profile, "ES384", notAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := storage_models.NewClient()
			client.ClientId = "client"
			client.BackchannelAuthenticationRequestSigningAlgorithm = tc.algorithm
			context := validators_contexts.NewClientConfigurationValidationContext(client)
			NewClientConfigurationValidator(tc.features).Validate(context)
			if tc.message == "" {
				if !context.IsValid {
					t.Fatalf("IsValid = false (%q), want valid", context.ErrorMessage)
				}
				return
			}
			if context.IsValid || context.ErrorMessage != tc.message {
				t.Fatalf("IsValid = %v (%q), want %q", context.IsValid, context.ErrorMessage, tc.message)
			}
		})
	}
}

func TestBackchannelRequestSigningAlgorithmRuleRunsAfterDPoP(t *testing.T) {
	client := storage_models.NewClient()
	client.ClientId = "client"
	client.RequireDPoP = true
	client.BackchannelAuthenticationRequestSigningAlgorithm = "ES256"
	context := validators_contexts.NewClientConfigurationValidationContext(client)
	NewClientConfigurationValidator(nil).Validate(context)
	if context.IsValid || strings.Contains(context.ErrorMessage, "backchannel") {
		t.Fatalf("ErrorMessage = %q, want the DPoP rule first", context.ErrorMessage)
	}
}
