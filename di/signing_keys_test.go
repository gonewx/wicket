// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

const (
	withheldCredentialText = "signing credential withheld: it cannot sign with its algorithm; the next usable credential signs instead"
	withheldKeyText        = "validation key withheld: it is not published, and tokens signed with it are refused"
	withheldRestText       = "more keys are withheld; no further one is logged"
)

// sharedKeys are generated once per name for all tests of the package.
var sharedKeys sync.Map

func sharedKey(name string, generate func() (crypto.Signer, error)) crypto.Signer {
	once, _ := sharedKeys.LoadOrStore(name, sync.OnceValue(func() crypto.Signer {
		key, err := generate()
		if err != nil {
			panic(err)
		}
		return key
	}))
	return once.(func() crypto.Signer)()
}

func rsaKey(bits int) *rsa.PrivateKey {
	return sharedKey(fmt.Sprint("RSA ", bits), func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, bits) }).(*rsa.PrivateKey)
}

func ecKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	return sharedKey(curve.Params().Name, func() (crypto.Signer, error) { return ecdsa.GenerateKey(curve, rand.Reader) }).(*ecdsa.PrivateKey)
}

// signingKeyFor returns a key that fits algorithm.
func signingKeyFor(algorithm string) crypto.Signer {
	switch algorithm {
	case "ES256":
		return ecKey(elliptic.P256())
	case "ES384":
		return ecKey(elliptic.P384())
	case "ES512":
		return ecKey(elliptic.P521())
	case "EdDSA":
		return sharedKey(algorithm, func() (crypto.Signer, error) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			return key, err
		})
	default:
		return rsaKey(2048)
	}
}

func credentialOf(kid, algorithm string, key any) *tokens.SigningCredentials {
	return &tokens.SigningCredentials{Kid: kid, Algorithm: algorithm, Key: key}
}

func validationKeyOf(kid, algorithm string, key any) *models.SecurityKeyInfo {
	return &models.SecurityKeyInfo{KeyId: kid, SigningAlgorithm: algorithm, Key: key}
}

// switchingKeysStore answers with the validation keys it currently holds.
type switchingKeysStore struct{ keys []*models.SecurityKeyInfo }

func (s *switchingKeysStore) GetValidationKeys(context.Context) ([]*models.SecurityKeyInfo, error) {
	return s.keys, nil
}

// keyServer is a server that signs with the keys of the host.
type keyServer struct {
	t       *testing.T
	handler http.Handler
	config  *ServerConfig
	signing []*switchingSigningStore
	keys    *switchingKeysStore
	log     *bytes.Buffer
}

func newKeyServer(t *testing.T, keys []*models.SecurityKeyInfo, credentials ...*tokens.SigningCredentials) *keyServer {
	t.Helper()
	root, config, log := newDataProtectionRoot(t)
	s := &keyServer{t: t, config: config, keys: &switchingKeysStore{keys}, log: log}
	godi.GetRequired[*config_options.WicketOptions](root).IssuerUri = "https://issuer.example"
	var stores []storage.SigningCredentialStore
	for _, credential := range credentials {
		store := &switchingSigningStore{credential: credential}
		s.signing, stores = append(s.signing, store), append(stores, store)
	}
	config.SetSigningCredentialStores(stores)
	config.SetValidationKeysStores([]storage.ValidationKeysStore{s.keys})

	secret := []*storage_models.Secret{{Value: utils.Sha256("secret"), Type: "SharedSecret"}}
	client := storage_models.NewClient()
	client.ClientId, client.ClientSecrets, client.AllowedScopes = "app", secret, []string{"api"}
	if err := client.SetAllowedGrantTypes([]string{wicket.GrantTypeClientCredentials}); err != nil {
		t.Fatal(err)
	}
	config.SetClients([]*storage_models.Client{client})
	scope, resource := storage_models.NewApiScope(), storage_models.NewApiResource()
	scope.Name, resource.Name, resource.Scopes, resource.ApiSecrets = "api", "resource", []string{"api"}, secret
	config.SetApiScopes([]*storage_models.ApiScope{scope})
	config.SetApiResources([]*storage_models.ApiResource{resource})
	config.Freeze()
	srv, err := server.DefaultServer(root)
	if err != nil {
		t.Fatal(err)
	}
	s.handler = srv.UseWicket()(http.NotFoundHandler())
	return s
}

func (s *keyServer) send(method, path, user string, form url.Values, header ...string) (int, map[string]any) {
	s.t.Helper()
	request := httptest.NewRequest(method, "https://issuer.example"+path, strings.NewReader(form.Encode()))
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(user, "secret")
	}
	for i := 0; i < len(header); i += 2 {
		request.Header.Set(header[i], header[i+1])
	}
	response := httptest.NewRecorder()
	s.handler.ServeHTTP(response, request)
	var body map[string]any
	_ = json.Unmarshal(response.Body.Bytes(), &body)
	return response.Code, body
}

func (s *keyServer) token() (int, string) {
	s.t.Helper()
	status, body := s.send(http.MethodPost, "/connect/token", "app", url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}})
	token, _ := body["access_token"].(string)
	return status, token
}

// tokenFrom returns a token whose header names kid.
func (s *keyServer) tokenFrom(kid string) string {
	s.t.Helper()
	status, token := s.token()
	header, _, _ := strings.Cut(token, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(header)
	var decoded struct{ Kid string }
	_ = json.Unmarshal(raw, &decoded)
	if status != http.StatusOK || decoded.Kid != kid {
		s.t.Fatalf("token: %d signed with %q, want 200 and %q", status, decoded.Kid, kid)
	}
	return token
}

// published returns the key ids of the key set document.
func (s *keyServer) published() []string {
	s.t.Helper()
	status, body := s.send(http.MethodGet, "/.well-known/openid-configuration/jwks", "", nil)
	if status != http.StatusOK {
		s.t.Fatalf("key set: %d", status)
	}
	kids := []string{}
	for _, key := range body["keys"].([]any) {
		for _, member := range []string{"d", "k", "p", "use", "x5t", "key_ops"} {
			if value, ok := key.(map[string]any)[member]; ok {
				s.t.Errorf("a published key holds %s: %v", member, value)
			}
		}
		kids = append(kids, fmt.Sprint(key.(map[string]any)["kid"]))
	}
	return kids
}

func (s *keyServer) active(token string) bool {
	s.t.Helper()
	status, body := s.send(http.MethodPost, "/connect/introspect", "resource", url.Values{"token": {token}})
	if status != http.StatusOK {
		s.t.Fatalf("introspection: %d", status)
	}
	return body["active"] == true
}

func (s *keyServer) userInfoWorks(token string) {
	s.t.Helper()
	if status, _ := s.send(http.MethodGet, "/connect/userinfo", "", nil, "Authorization", "Bearer "+token); status >= 500 {
		s.t.Errorf("user information: %d", status)
	}
}

func (s *keyServer) lines(parts ...string) []string { return linesWith(s.log.String(), parts...) }

func jsonWebKeyOf(t *testing.T, raw any, members map[string]any) jwk.Key {
	t.Helper()
	key, err := jwk.Import(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range members {
		if err := key.Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	return key
}

func TestUnusableValidationKeyIsWithheld(t *testing.T) {
	t.Parallel()

	good := rsaKey(2048)
	der, err := x509.MarshalPKIXPublicKey(&good.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	for name, bad := range map[string]*models.SecurityKeyInfo{
		"1024 bits":             validationKeyOf("bad", "RS256", &rsaKey(1024).PublicKey),
		"another curve":         validationKeyOf("bad", "ES256", &ecKey(elliptic.P384()).PublicKey),
		"another type":          validationKeyOf("bad", "ES256", &good.PublicKey),
		"no algorithm":          validationKeyOf("bad", "", &good.PublicKey),
		"algorithm none":        validationKeyOf("bad", "none", &good.PublicKey),
		"encryption algorithm":  validationKeyOf("bad", "RSA-OAEP", &good.PublicKey),
		"unknown algorithm":     validationKeyOf("bad", "bogus-alg", &good.PublicKey),
		"nil":                   validationKeyOf("bad", "RS256", nil),
		"nil pointer":           validationKeyOf("bad", "RS256", (*rsa.PublicKey)(nil)),
		"incomplete":            validationKeyOf("bad", "ES256", &ecdsa.PublicKey{Curve: elliptic.P256()}),
		"certificate":           validationKeyOf("bad", "RS256", &x509.Certificate{PublicKey: &good.PublicKey}),
		"PEM":                   validationKeyOf("bad", "RS256", encoded),
		"symmetric":             validationKeyOf("bad", "HS256", make([]byte, 32)),
		"symmetric JSON key":    validationKeyOf("bad", "HS256", jsonWebKeyOf(t, make([]byte, 32), nil)),
		"JSON key, other curve": validationKeyOf("bad", "ES256", jsonWebKeyOf(t, &ecKey(elliptic.P384()).PublicKey, nil)),
		"without a key id":      validationKeyOf("", "RS256", &rsaKey(1024).PublicKey),
		"shares the key id":     validationKeyOf("good", "RS256", &rsaKey(1024).PublicKey),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The bad key comes first.
			s := newKeyServer(t, []*models.SecurityKeyInfo{bad, validationKeyOf("good", "RS256", &good.PublicKey)}, credentialOf("good", "RS256", good))
			token := s.tokenFrom("good")
			for range 2 {
				if kids := s.published(); len(kids) != 1 || kids[0] != "good" {
					t.Errorf("published %q, want the good key", kids)
				}
				if !s.active(token) {
					t.Error("a token signed with the good key is not active")
				}
				s.userInfoWorks(token)
			}
			kid := bad.KeyId
			if kid == "" {
				kid = "\"\""
			}
			if lines := s.lines("level=WARN", withheldKeyText, "kid="+kid, "reason="); len(lines) != 1 {
				t.Errorf("warnings %v, want one with the key id", lines)
			}
			if strings.Contains(s.log.String(), "PUBLIC KEY") {
				t.Errorf("the log holds the key: %s", s.log)
			}
		})
	}
}

func TestValidationKeyMayBeAJsonWebKey(t *testing.T) {
	t.Parallel()

	members := map[string]any{"use": "enc", "kid": "other", "alg": "RS512", "x5t": "thumbprint"}
	for name, key := range map[string]jwk.Key{
		"public":  jsonWebKeyOf(t, &rsaKey(2048).PublicKey, members),
		"private": jsonWebKeyOf(t, rsaKey(2048), members),
	} {
		s := newKeyServer(t, []*models.SecurityKeyInfo{validationKeyOf("mine", "RS256", key)}, credentialOf("mine", "RS256", rsaKey(2048)))
		token := s.tokenFrom("mine")
		if kids := s.published(); len(kids) != 1 || kids[0] != "mine" {
			t.Errorf("%s: published %q", name, kids)
		}
		_, body := s.send(http.MethodGet, "/.well-known/openid-configuration/jwks", "", nil)
		if alg := body["keys"].([]any)[0].(map[string]any)["alg"]; alg != "RS256" {
			t.Errorf("%s: published with alg %v", name, alg)
		}
		if !s.active(token) {
			t.Errorf("%s: the token is not active", name)
		}
	}
}

const unusableCredentialsText = "signing credentials cannot be used: "

func TestFreezeRefusesUnusableSigningCredentials(t *testing.T) {
	t.Parallel()

	failing := fixedSigningCredentialStore{err: errors.New("dial db: password=hunter2")}
	of := func(credentials ...*tokens.SigningCredentials) []storage.SigningCredentialStore {
		return signingStoresOf(credentials...)
	}
	publicOnly := &rsaKey(2048).PublicKey
	for name, tc := range map[string]struct {
		stores []storage.SigningCredentialStore
		// problems is the text after the prefix; empty means Freeze succeeds.
		problems string
	}{
		"1024 bits":     {of(credentialOf("a", "PS256", rsaKey(1024))), "signing credential of store 0: PS256 needs a key of at least 2048 bits, not 1024"},
		"another curve": {of(credentialOf("a", "ES256", ecKey(elliptic.P384()))), "signing credential of store 0: ES256 needs a key on curve P-256, not P-384"},
		"another type":  {of(credentialOf("a", "PS256", ecKey(elliptic.P256()))), "signing credential of store 0: PS256 needs a key of type RSA, not EC"},
		"public key":    {of(credentialOf("a", "PS256", publicOnly)), "signing credential of store 0: PS256 has only a public key, which cannot sign"},
		"signer without a public key": {of(credentialOf("a", "PS256", struct{ crypto.Signer }{})),
			"signing credential of store 0: PS256: the signer has no usable public key: Public has to return *rsa.PublicKey, *ecdsa.PublicKey or ed25519.PublicKey"},
		"no algorithm": {of(credentialOf("a", "", rsaKey(2048))), "signing credential of store 0: it has no algorithm"},
		"no key":       {of(credentialOf("a", "ES256", nil)), "signing credential of store 0: ES256 has no key"},
		"nil store":    {[]storage.SigningCredentialStore{nil}, "signing credential store 0 is nil"},
		"every problem at once": {
			append(of(signingCredentialOf("ES256"), credentialOf("a", "PS256", rsaKey(1024)), nil), nil, (*switchingSigningStore)(nil), fixedSigningCredentialStore{credential: credentialOf("b", "ES256", ecKey(elliptic.P521()))}),
			"signing credential of store 1: PS256 needs a key of at least 2048 bits, not 1024; signing credential store 3 is nil; signing credential store 4 is nil; signing credential of store 5: ES256 needs a key on curve P-256, not P-521",
		},
		"a store that fails hides nothing": {
			append([]storage.SigningCredentialStore{failing}, of(credentialOf("a", "PS256", rsaKey(1024)))...),
			"signing credential of store 1: PS256 needs a key of at least 2048 bits, not 1024",
		},
		"PS256":             {of(signingCredentialOf("PS256")), ""},
		"ES256":             {of(signingCredentialOf("ES256")), ""},
		"JSON web key":      {of(credentialOf("a", "ES256", jsonWebKeyOf(t, ecKey(elliptic.P256()), nil))), ""},
		"wrapped signer":    {of(credentialOf("a", "PS256", struct{ crypto.Signer }{rsaKey(2048)})), ""},
		"no credential yet": {of(nil), ""},
		"no store":          {nil, ""},
	} {
		for profile, declare := range map[string]func(*ServerConfig){
			"default": func(*ServerConfig) {},
			"high security": func(cfg *ServerConfig) {
				cfg.EnableHighSecurityProfile()
				enableHighSecurityPrerequisites(cfg)
			},
		} {
			t.Run(name+"/"+profile, func(t *testing.T) {
				t.Parallel()
				_, cfg := highSecurityRoot(t)
				cfg.SetLogger(discardFreezeLogger())
				declare(cfg)
				cfg.SetSigningCredentialStores(tc.stores)
				if tc.problems == "" {
					cfg.Freeze()
					return
				}
				if text := panicText(t, cfg.Freeze); text != unusableCredentialsText+tc.problems {
					t.Errorf("panic text %q, want %q", text, unusableCredentialsText+tc.problems)
				}
			})
		}
	}

	t.Run("algorithms without the profile", func(t *testing.T) {
		t.Parallel()
		for _, algorithm := range []string{"RS256", "RS384", "RS512", "PS384", "PS512", "ES384", "ES512", "EdDSA"} {
			_, cfg, _ := newDataProtectionRoot(t)
			cfg.SetSigningCredentialStores(of(signingCredentialOf(algorithm)))
			cfg.Freeze()
		}
	})
	t.Run("a store that only fails", func(t *testing.T) {
		t.Parallel()
		_, cfg, out := newDataProtectionRoot(t)
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{failing})
		cfg.Freeze()
		if lines := linesWith(out.String(), "level=WARN", "so neither their keys, the algorithm lists nor the default credential were checked"); len(lines) != 1 {
			t.Errorf("warnings %v, want one", lines)
		}
		if strings.Contains(out.String(), "hunter2") {
			t.Errorf("the log holds the text of the error: %s", out)
		}
	})
	t.Run("automatic keys", func(t *testing.T) {
		t.Parallel()
		root, cfg, _ := newDataProtectionRoot(t)
		godi.GetRequired[*config_options.WicketOptions](root).KeyManagement.Enabled = true
		cfg.EnableDataProtection()
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{nil})
		cfg.Freeze()
	})
	t.Run("a store that panics", func(t *testing.T) {
		t.Parallel()
		_, cfg, _ := newDataProtectionRoot(t)
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{signingStoreFunc(func(context.Context) (*tokens.SigningCredentials, error) { panic("no database") })})
		if text := panicText(t, cfg.Freeze); text != "no database" {
			t.Errorf("panic text %q, want that of the store", text)
		}
	})
}

// The keys may be replaced step by step while the server runs, and every
// step that leaves no unusable credential behind can be started from.
func TestReplacingAnUnusableCredential(t *testing.T) {
	t.Parallel()

	for name, former := range map[string]*tokens.SigningCredentials{
		"another curve": credentialOf("old", "ES256", ecKey(elliptic.P384())),
		"1024 bits":     credentialOf("old", "RS256", rsaKey(1024)),
	} {
		formerKey := validationKeyOf("old", former.Algorithm, former.Key.(crypto.Signer).Public())
		current := credentialOf("new", "ES256", ecKey(elliptic.P256()))
		currentKey := validationKeyOf("new", "ES256", &ecKey(elliptic.P256()).PublicKey)
		for step, tc := range map[string]struct {
			credentials []*tokens.SigningCredentials
			keys        []*models.SecurityKeyInfo
			starts      bool
		}{
			"before":                          {[]*tokens.SigningCredentials{former}, []*models.SecurityKeyInfo{formerKey}, false},
			"new key published":               {[]*tokens.SigningCredentials{former}, []*models.SecurityKeyInfo{formerKey, currentKey}, false},
			"old credential kept as a second": {[]*tokens.SigningCredentials{current, former}, []*models.SecurityKeyInfo{formerKey, currentKey}, false},
			"credential replaced":             {[]*tokens.SigningCredentials{current}, []*models.SecurityKeyInfo{formerKey, currentKey}, true},
			"old key removed":                 {[]*tokens.SigningCredentials{current}, []*models.SecurityKeyInfo{currentKey}, true},
		} {
			t.Run(name+"/"+step, func(t *testing.T) {
				t.Parallel()
				if !tc.starts {
					if text := panicText(t, func() { newKeyServer(t, tc.keys, tc.credentials...) }); !strings.HasPrefix(text, unusableCredentialsText) {
						t.Errorf("panic text %q", text)
					}
					return
				}
				s := newKeyServer(t, tc.keys, tc.credentials...)
				token := s.tokenFrom("new")
				if kids := s.published(); len(kids) != 1 || kids[0] != "new" {
					t.Errorf("published %q, want the new key", kids)
				}
				if !s.active(token) {
					t.Error("the token is not active")
				}
			})
		}
	}
}

func TestUnusableCredentialIsWithheldAtRunTime(t *testing.T) {
	t.Parallel()

	first, second := rsaKey(2048), ecKey(elliptic.P256())
	keys := []*models.SecurityKeyInfo{validationKeyOf("first", "RS256", &first.PublicKey), validationKeyOf("second", "ES256", &second.PublicKey)}
	bad := credentialOf("bad", "RS256", rsaKey(1024))
	badKey := validationKeyOf("bad", "RS256", &rsaKey(1024).PublicKey)

	t.Run("another credential signs", func(t *testing.T) {
		t.Parallel()
		s := newKeyServer(t, keys, credentialOf("first", "RS256", first), credentialOf("second", "ES256", second))
		before := s.tokenFrom("first")
		s.signing[0].credential = bad
		s.keys.keys = append([]*models.SecurityKeyInfo{badKey}, keys...)
		for range 3 {
			token := s.tokenFrom("second")
			if !s.active(token) || !s.active(before) {
				t.Error("a token is not active")
			}
			s.userInfoWorks(token)
			if kids := s.published(); len(kids) != 2 {
				t.Errorf("published %q, want the two usable keys", kids)
			}
		}
		credentialLines, keyLines := s.lines("level=WARN", withheldCredentialText), s.lines("level=WARN", withheldKeyText)
		if len(credentialLines) != 1 || !strings.Contains(credentialLines[0], "kid=bad reason=\"RS256 needs a key of at least 2048 bits, not 1024\"") {
			t.Errorf("warnings about the credential %v, want one", credentialLines)
		}
		if len(keyLines) != 1 || !strings.Contains(keyLines[0], "kid=bad reason=") {
			t.Errorf("warnings about the validation key %v, want one", keyLines)
		}
		if modulus := rsaKey(1024).N; strings.Contains(s.log.String(), modulus.String()) || strings.Contains(s.log.String(), modulus.Text(16)) {
			t.Error("the log holds the key")
		}

		s.signing[0].credential = credentialOf("first", "RS256", first)
		s.tokenFrom("first")
	})
	t.Run("the algorithms a client accepts still count", func(t *testing.T) {
		t.Parallel()
		s := newKeyServer(t, keys, credentialOf("first", "RS256", first), credentialOf("second", "ES256", second))
		s.config.ApiResources()[0].AllowedAccessTokenSigningAlgorithms = []string{"RS256"}
		s.tokenFrom("first")
		s.signing[0].credential = bad
		if status, _ := s.token(); status != http.StatusInternalServerError {
			t.Errorf("token: %d, want 500 and no token of another algorithm", status)
		}
	})
	t.Run("no other credential", func(t *testing.T) {
		t.Parallel()
		s := newKeyServer(t, keys, credentialOf("first", "RS256", first))
		before := s.tokenFrom("first")
		s.signing[0].credential = bad
		if status, _ := s.token(); status != http.StatusInternalServerError {
			t.Errorf("token: %d, want 500", status)
		}
		if kids := s.published(); len(kids) != 2 {
			t.Errorf("published %q, want both keys", kids)
		}
		if !s.active(before) {
			t.Error("a token issued before is not active")
		}
		s.userInfoWorks(before)
	})
	t.Run("a limited number of warnings", func(t *testing.T) {
		t.Parallel()
		s := newKeyServer(t, keys, credentialOf("first", "RS256", first))
		for i := range 150 {
			s.signing[0].credential = credentialOf(fmt.Sprintf("bad %d", i), "RS256", rsaKey(1024))
			s.token()
		}
		s.keys.keys = append([]*models.SecurityKeyInfo{badKey}, keys...)
		s.published()
		if n := len(s.lines("level=WARN", withheldCredentialText)) + len(s.lines("level=WARN", withheldKeyText)); n != 100 {
			t.Errorf("%d warnings, want 100", n)
		}
		if n := len(s.lines("level=WARN", withheldRestText)); n != 1 {
			t.Errorf("%d notices that no more are logged, want 1", n)
		}
	})
}

// The bubble has a clock of its own and fails the test when one of its
// goroutines never ends.
func TestAStoreThatWasGivenUpLeavesNoGoroutine(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]func() (*tokens.SigningCredentials, error){
		"credential": func() (*tokens.SigningCredentials, error) { return signingCredentialOf("ES256"), nil },
		"error":      func() (*tokens.SigningCredentials, error) { return nil, errors.New("late") },
		"panic":      func() (*tokens.SigningCredentials, error) { panic("late") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var returned atomic.Bool
				store := signingStoreFunc(func(context.Context) (*tokens.SigningCredentials, error) {
					<-release
					returned.Store(true)
					return answer()
				})
				reads := readSigningCredentials([]storage.SigningCredentialStore{store}, time.Second)
				if reads[0].err == nil || returned.Load() {
					t.Errorf("read %+v, want the store given up before it returns", reads[0])
				}
				close(release)
				synctest.Wait()
				if !returned.Load() {
					t.Error("the store did not return")
				}
			})
		})
	}
}

// Not parallel: it shortens the time limits.
func TestFreezeDoesNotWaitForever(t *testing.T) {
	if signingCredentialReadLimit != 5*time.Second || highSecurityProfileSigningCredentialReadLimit != 30*time.Second {
		t.Errorf("limits %s and %s, want 5s and 30s", signingCredentialReadLimit, highSecurityProfileSigningCredentialReadLimit)
	}
	limits := [2]time.Duration{signingCredentialReadLimit, highSecurityProfileSigningCredentialReadLimit}
	t.Cleanup(func() {
		signingCredentialReadLimit, highSecurityProfileSigningCredentialReadLimit = limits[0], limits[1]
	})
	// The limit that does not apply is long enough to be noticed.
	shorten := func(profile bool) {
		signingCredentialReadLimit, highSecurityProfileSigningCredentialReadLimit = 50*time.Millisecond, time.Hour
		if profile {
			signingCredentialReadLimit, highSecurityProfileSigningCredentialReadLimit = time.Hour, 50*time.Millisecond
		}
	}

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	reads := &atomic.Int32{}
	givesUp := signingStoreFunc(func(ctx context.Context) (*tokens.SigningCredentials, error) {
		reads.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ignoresTheContext := signingStoreFunc(func(context.Context) (*tokens.SigningCredentials, error) {
		reads.Add(1)
		<-release
		panic("nobody waits for this any more")
	})
	holding := func(credential *tokens.SigningCredentials) signingStoreFunc {
		return func(context.Context) (*tokens.SigningCredentials, error) {
			reads.Add(1)
			return credential, nil
		}
	}
	good := holding(signingCredentialOf("ES256"))
	bad := holding(credentialOf("bad", "ES256", ecKey(elliptic.P384())))
	const problem = "signing credential of store %d: ES256 needs a key on curve P-256, not P-384"

	for name, tc := range map[string]struct {
		stores []storage.SigningCredentialStore
		// problem is the panic text without its prefix; empty means none.
		problem string
		// unread are the stores that did not answer.
		unread []int
	}{
		"gives up when its context ends": {[]storage.SigningCredentialStore{givesUp, good}, "", []int{0}},
		"ignores its context":            {[]storage.SigningCredentialStore{good, ignoresTheContext}, "", []int{1}},
		"both":                           {[]storage.SigningCredentialStore{ignoresTheContext, givesUp, ignoresTheContext}, "", []int{0, 1, 2}},
		"hide no unusable credential":    {[]storage.SigningCredentialStore{ignoresTheContext, givesUp, bad}, fmt.Sprintf(problem, 2), nil},
	} {
		for _, profile := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/profile %v", name, profile), func(t *testing.T) {
				shorten(profile)
				_, cfg := highSecurityRoot(t)
				logger, out := bufferLogger(slog.LevelDebug)
				cfg.SetLogger(logger)
				if profile {
					cfg.EnableHighSecurityProfile()
					enableHighSecurityPrerequisites(cfg)
				}
				cfg.SetSigningCredentialStores(tc.stores)
				reads.Store(0)
				text := make(chan string, 1)
				go func() {
					defer func() { text <- fmt.Sprint(recover()) }()
					cfg.Freeze()
				}()
				var got string
				select {
				case got = <-text:
				case <-time.After(10 * time.Second):
					t.Fatal("Freeze still waits")
				}
				want := "<nil>"
				switch {
				case tc.problem != "":
					want = unusableCredentialsText + tc.problem
				case profile:
					missing := []string{}
					for _, index := range tc.unread {
						missing = append(missing, fmt.Sprintf("signing credential store %d could not be read to check its algorithm", index))
					}
					want = "high security profile cannot be served: " + strings.Join(missing, "; ")
				}
				if got != want {
					t.Errorf("Freeze panicked with %q, want %q", got, want)
				}
				if want == "<nil>" {
					if lines := linesWith(out.String(), "level=WARN", unknownCredentialsText, "errorType=context.deadlineExceededError"); len(lines) != 1 {
						t.Errorf("warnings %v, want one: %s", lines, out)
					}
				}
				if n := int(reads.Load()); n != len(tc.stores) {
					t.Errorf("%d reads of %d stores, want one each", n, len(tc.stores))
				}
			})
		}
	}

	// Each store answers only once the other one was asked.
	t.Run("all stores are read at the same time", func(t *testing.T) {
		signingCredentialReadLimit = 10 * time.Second
		var asked sync.WaitGroup
		asked.Add(2)
		waiting := signingStoreFunc(func(ctx context.Context) (*tokens.SigningCredentials, error) {
			asked.Done()
			all := make(chan struct{})
			go func() { asked.Wait(); close(all) }()
			select {
			case <-all:
				return signingCredentialOf("ES256"), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		_, cfg, out := newDataProtectionRoot(t)
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{waiting, waiting})
		cfg.Freeze()
		if lines := linesWith(out.String(), unknownCredentialsText); len(lines) != 0 {
			t.Errorf("warnings %v, want none", lines)
		}
	})
}
