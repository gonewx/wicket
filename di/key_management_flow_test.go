// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/server"
	services_impl "github.com/gonewx/wicket/services/impl"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

// The tests in this file assemble servers the way a host does, through exported
// API only, and look at them over HTTP.

const (
	keyFlowIssuer = "https://issuer.example"
	keyFlowSecret = "secret"
)

// keyFlowClock is the time the key managers of all instances see.
type keyFlowClock struct {
	mu  sync.Mutex
	now time.Time
}

func newKeyFlowClock() *keyFlowClock { return &keyFlowClock{now: time.Now()} }

func (c *keyFlowClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *keyFlowClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func dataProtectionKeyOf(fill byte) []byte { return bytes.Repeat([]byte{fill}, 32) }

func es256Keys(options *config_options.KeyManagementOptions) {
	options.AllowedAlgorithms = []string{keymgmt.AlgES256}
	options.DefaultAlgorithm = keymgmt.AlgES256
}

// keyFlowServer is one running instance.
type keyFlowServer struct {
	t       *testing.T
	root    *di.Root
	options *config_options.WicketOptions
	http    *httptest.Server
	once    sync.Once
}

// startKeyFlowServer assembles an instance with one machine client and one API,
// lets configure finish it, freezes it and serves it over HTTP.
func startKeyFlowServer(t *testing.T, configure func(*di.ServerConfig, *config_options.WicketOptions)) *keyFlowServer {
	t.Helper()
	root, err := di.NewRoot()
	if err != nil {
		t.Fatalf("NewRoot: %v", err)
	}
	cfg := root.ServerConfig()
	cfg.SetLogger(slog.New(slog.DiscardHandler))
	cfg.AllowInMemoryFallback()

	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256(keyFlowSecret)
	scope := storage_models.NewApiScope()
	scope.Name = "api"
	cfg.SetApiScopes([]*storage_models.ApiScope{scope})
	api := storage_models.NewApiResource()
	api.Name = "api-resource"
	api.Scopes = []string{"api"}
	api.ApiSecrets = []*storage_models.Secret{secret}
	cfg.SetApiResources([]*storage_models.ApiResource{api})
	client := storage_models.NewClient()
	client.ClientId = "machine"
	client.ClientSecrets = []*storage_models.Secret{secret}
	client.AllowedScopes = []string{"api"}
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesClientCredentials); err != nil {
		t.Fatal(err)
	}
	cfg.SetClients([]*storage_models.Client{client})

	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.IssuerUri = keyFlowIssuer
	configure(cfg, options)
	cfg.Freeze()

	srv, err := server.DefaultServer(root)
	if err != nil {
		t.Fatalf("DefaultServer: %v", err)
	}
	s := &keyFlowServer{t: t, root: root, options: options, http: httptest.NewServer(srv.UseWicket()(http.NotFoundHandler()))}
	t.Cleanup(s.stop)
	return s
}

func (s *keyFlowServer) stop() {
	s.once.Do(func() {
		s.http.Close()
		if err := s.root.Close(); err != nil {
			s.t.Errorf("close root: %v", err)
		}
	})
}

func (s *keyFlowServer) get(path string) (int, []byte) {
	s.t.Helper()
	response, err := http.Get(s.http.URL + path)
	if err != nil {
		s.t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return response.StatusCode, body
}

func (s *keyFlowServer) post(path, user string, form url.Values) (int, map[string]any) {
	s.t.Helper()
	request, err := http.NewRequest(http.MethodPost, s.http.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		s.t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(user, keyFlowSecret)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		s.t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = response.Body.Close() }()
	var body map[string]any
	_ = json.NewDecoder(response.Body).Decode(&body)
	return response.StatusCode, body
}

func (s *keyFlowServer) requestToken() (int, string) {
	s.t.Helper()
	status, body := s.post("/connect/token", "machine", url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}})
	token, _ := body["access_token"].(string)
	return status, token
}

// issue returns a new access token.
func (s *keyFlowServer) issue() string {
	s.t.Helper()
	status, token := s.requestToken()
	if status != http.StatusOK || token == "" {
		s.t.Fatalf("token endpoint answered %d and token %q, want 200 and a token", status, token)
	}
	return token
}

// active asks the introspection endpoint about a token.
func (s *keyFlowServer) active(token string) bool {
	s.t.Helper()
	status, body := s.post("/connect/introspect", "api-resource", url.Values{"token": {token}})
	if status != http.StatusOK {
		s.t.Fatalf("introspection answered %d", status)
	}
	active, _ := body["active"].(bool)
	return active
}

func (s *keyFlowServer) discovery() map[string]any {
	s.t.Helper()
	status, body := s.get("/.well-known/openid-configuration")
	if status != http.StatusOK {
		s.t.Fatalf("discovery answered %d: %s", status, body)
	}
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		s.t.Fatal(err)
	}
	return document
}

// keySet fetches the key set from where discovery says it is.
func (s *keyFlowServer) keySet() jwk.Set {
	s.t.Helper()
	location, _ := s.discovery()["jwks_uri"].(string)
	path, ok := strings.CutPrefix(location, s.http.URL)
	if !ok {
		s.t.Fatalf("discovery names the key set %q", location)
	}
	status, body := s.get(path)
	if status != http.StatusOK {
		s.t.Fatalf("the key set endpoint answered %d: %s", status, body)
	}
	set, err := jwk.Parse(body)
	if err != nil {
		s.t.Fatalf("parse key set: %v", err)
	}
	return set
}

func (s *keyFlowServer) kids() []string {
	s.t.Helper()
	set := s.keySet()
	var kids []string
	for i := range set.Len() {
		key, _ := set.Key(i)
		kid, _ := key.KeyID()
		kids = append(kids, kid)
	}
	slices.Sort(kids)
	return kids
}

// verify checks the signature of a token against the published keys.
func (s *keyFlowServer) verify(token string) {
	s.t.Helper()
	if _, err := jws.Verify([]byte(token), jws.WithKeySet(s.keySet())); err != nil {
		s.t.Fatalf("the published key set does not verify the token: %v", err)
	}
}

func signedWith(t *testing.T, token string) (kid, algorithm string) {
	t.Helper()
	message, err := jws.Parse([]byte(token))
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	header := message.Signatures()[0].ProtectedHeaders()
	kid, _ = header.KeyID()
	alg, _ := header.Algorithm()
	return kid, alg.String()
}

// withKeys enables automatic key management the documented way.
func withKeys(records keymgmt.RecordStore, dataProtectionKey []byte, clock keymgmt.Clock, adjust ...func(*config_options.KeyManagementOptions)) func(*di.ServerConfig, *config_options.WicketOptions) {
	return func(cfg *di.ServerConfig, options *config_options.WicketOptions) {
		cfg.SetRecordStore(records)
		cfg.EnableDataProtection()
		cfg.SetDataProtectionKey(dataProtectionKey)
		options.KeyManagement.Enabled = true
		options.KeyManagement.Clock = clock
		for _, change := range adjust {
			change(options.KeyManagement)
		}
	}
}

func TestEnabledKeyManagementServesTokensAndKeys(t *testing.T) {
	t.Parallel()

	for name, algorithms := range map[string]func(*config_options.KeyManagementOptions){
		"RS256": func(*config_options.KeyManagementOptions) {},
		"ES256": es256Keys,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := startKeyFlowServer(t, withKeys(keymgmt.NewMemoryRecordStore(), dataProtectionKeyOf(1), nil, algorithms))
			token := s.issue()
			s.verify(token)
			kid, algorithm := signedWith(t, token)
			if algorithm != name {
				t.Errorf("the token is signed with %s", algorithm)
			}
			if kids := s.kids(); !slices.Equal(kids, []string{kid}) {
				t.Errorf("published keys %v, want only %s", kids, kid)
			}
			document := s.discovery()
			if got := fmt.Sprint(document["id_token_signing_alg_values_supported"]); got != "["+name+"]" {
				t.Errorf("discovery announces the signing algorithms %s", got)
			}
			if !s.active(token) {
				t.Error("introspection refuses the token of the same server")
			}
		})
	}
}

// Automatic key management makes keys of the default algorithm only. An API
// resource that lists another one gets no JWT; reference tokens are not signed,
// so clients that use them are served, and Freeze says so.
func TestAlgorithmsListedByAnApiResourceStopItsJwtAccessTokens(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	var client *storage_models.Client
	enable := withKeys(keymgmt.NewMemoryRecordStore(), dataProtectionKeyOf(1), nil, es256Keys)
	s := startKeyFlowServer(t, func(cfg *di.ServerConfig, options *config_options.WicketOptions) {
		enable(cfg, options)
		cfg.ApiResources()[0].AllowedAccessTokenSigningAlgorithms = []string{keymgmt.AlgRS256}
		client = cfg.Clients()[0]
		cfg.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	})
	s.root.ServerConfig().SetLogger(slog.New(slog.DiscardHandler))
	if warnings := linesOf(logs.String(), "level=WARN", "requests for its JWT access tokens (not reference tokens) fail"); len(warnings) != 1 {
		t.Errorf("Freeze logs %d warnings about the API resource, want 1: %s", len(warnings), logs.String())
	}
	if status, token := s.requestToken(); status != http.StatusInternalServerError || token != "" {
		t.Errorf("a JWT access token is answered with %d and %q, want 500", status, token)
	}

	client.AccessTokenType = wicket.AccessTokenTypeReference
	token := s.issue()
	if strings.Contains(token, ".") {
		t.Fatalf("%q is not a reference token", token)
	}
	if !s.active(token) {
		t.Error("introspection refuses the reference token")
	}
}

func linesOf(log string, parts ...string) []string {
	var out []string
	for line := range strings.Lines(log) {
		if !slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(line, part) }) {
			out = append(out, line)
		}
	}
	return out
}

// Replacing the whole options value enables key management as well.
func TestKeyManagementOptionsMayBeReplaced(t *testing.T) {
	t.Parallel()

	s := startKeyFlowServer(t, func(cfg *di.ServerConfig, options *config_options.WicketOptions) {
		cfg.SetRecordStore(keymgmt.NewMemoryRecordStore())
		cfg.EnableDataProtection()
		cfg.SetDataProtectionKey(dataProtectionKeyOf(1))
		options.KeyManagement = &config_options.KeyManagementOptions{Enabled: true, AllowedAlgorithms: []string{keymgmt.AlgES256}}
	})
	s.verify(s.issue())
}

func TestTokensOutliveARestart(t *testing.T) {
	t.Parallel()

	records := keymgmt.NewMemoryRecordStore()
	first := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil, es256Keys))
	token := first.issue()
	kid, _ := signedWith(t, token)
	first.stop()

	second := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil, es256Keys))
	second.verify(token)
	if !second.active(token) {
		t.Error("introspection refuses a token issued before the restart")
	}
	if again, _ := signedWith(t, second.issue()); again != kid {
		t.Errorf("signing with %s after the restart, want still %s", again, kid)
	}
	if kids := second.kids(); !slices.Equal(kids, []string{kid}) {
		t.Errorf("published keys %v, want only %s", kids, kid)
	}

	// Another data protection key makes the old private key unusable, not the
	// tokens it signed.
	third := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(2), nil, es256Keys))
	fresh := third.issue()
	if other, _ := signedWith(t, fresh); other == kid {
		t.Error("the third server signs with a key it cannot unprotect")
	}
	for _, issued := range []string{token, fresh} {
		third.verify(issued)
		if !third.active(issued) {
			t.Error("introspection of the third server refuses a token")
		}
	}
}

func TestAnotherAlgorithmTakesEffectWithTheNextAssembly(t *testing.T) {
	t.Parallel()

	records := keymgmt.NewMemoryRecordStore()
	before := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil))
	old := before.issue()
	before.stop()

	after := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil, es256Keys))
	fresh := after.issue()
	if _, algorithm := signedWith(t, fresh); algorithm != "ES256" {
		t.Errorf("new tokens are signed with %s", algorithm)
	}
	after.verify(old)
	after.verify(fresh)
	if !after.active(old) {
		t.Error("introspection refuses the token of the former algorithm")
	}
	if got := fmt.Sprint(after.discovery()["id_token_signing_alg_values_supported"]); got != "[ES256]" {
		t.Errorf("discovery announces %s", got)
	}
}

// managedValidationKeys publishes the public keys of a key manager.
type managedValidationKeys struct{ manager *keymgmt.Manager }

func (s managedValidationKeys) GetValidationKeys(ctx context.Context) ([]*models.SecurityKeyInfo, error) {
	return s.manager.ValidationKeys(ctx)
}

// newHostManager builds a key manager beside a container, with the settings
// withKeys gives the container.
func newHostManager(t *testing.T, records keymgmt.RecordStore, dataProtectionKey []byte, clock keymgmt.Clock) *keymgmt.Manager {
	t.Helper()
	provider, err := services_impl.NewAEADDataProtectionProvider(dataProtectionKey)
	if err != nil {
		t.Fatal(err)
	}
	manager := keymgmt.NewManager(keymgmt.Config{
		Enabled: true, AutoCreate: true,
		AllowedAlgorithms: []string{keymgmt.AlgES256}, DefaultAlgorithm: keymgmt.AlgES256,
	}, records, provider, clock, nil, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = manager.Close() })
	return manager
}

// TestMoveFromHostCredentialsToManagedKeys goes through every documented step of
// the move, with the two kinds of instances running side by side in between,
// and back again.
func TestMoveFromHostCredentialsToManagedKeys(t *testing.T) {
	t.Parallel()

	clock := newKeyFlowClock()
	records := keymgmt.NewMemoryRecordStore()
	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := tokens.NewSigningCredentials(hostKey, tokens.WithAlgorithm("ES256"), tokens.WithKid("host-key"))
	if err != nil {
		t.Fatal(err)
	}
	hostSigning := []storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(credential)}
	hostValidation := storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
		{Key: &hostKey.PublicKey, SigningAlgorithm: "ES256", KeyId: "host-key"},
	})

	// Publish the new public key beside the old one and go on signing with the
	// old credential, on every instance.
	publishing := func() *keyFlowServer {
		manager := newHostManager(t, records, dataProtectionKeyOf(1), clock)
		return startKeyFlowServer(t, func(cfg *di.ServerConfig, _ *config_options.WicketOptions) {
			cfg.SetSigningCredentialStores(hostSigning)
			cfg.SetValidationKeysStores([]storage.ValidationKeysStore{hostValidation, managedValidationKeys{manager}})
		})
	}
	first := publishing()
	published := first.kids()
	if len(published) != 2 || !slices.Contains(published, "host-key") {
		t.Fatalf("published keys %v, want the host key and a managed one", published)
	}
	managedKid := published[1-slices.Index(published, "host-key")]
	oldToken := first.issue()
	if kid, _ := signedWith(t, oldToken); kid != "host-key" {
		t.Fatalf("signing with %s before the switch, want the host key", kid)
	}

	// Wait until every relying party has seen the new key.
	clock.advance(24 * time.Hour)

	// Enable key management, without the signing credential and with the old
	// public key.
	managed := func(validation ...storage.ValidationKeysStore) *keyFlowServer {
		return startKeyFlowServer(t, func(cfg *di.ServerConfig, options *config_options.WicketOptions) {
			withKeys(records, dataProtectionKeyOf(1), clock, es256Keys)(cfg, options)
			cfg.SetValidationKeysStores(validation)
		})
	}
	second := managed(hostValidation)
	newToken := second.issue()
	if kid, _ := signedWith(t, newToken); kid != managedKid {
		t.Fatalf("signing with %s after the switch, want the published %s", kid, managedKid)
	}
	for _, s := range []*keyFlowServer{first, second} {
		for _, token := range []string{oldToken, newToken, first.issue()} {
			s.verify(token)
			if !s.active(token) {
				t.Error("a token is refused while both kinds of instances run")
			}
		}
	}

	// Going back is the first step again.
	first.stop()
	back := publishing()
	if kid, _ := signedWith(t, back.issue()); kid != "host-key" {
		t.Errorf("signing with %s after going back, want the host key", kid)
	}
	if !back.active(newToken) {
		t.Error("going back makes the tokens of the managed key invalid")
	}
	back.stop()
	second.stop()

	// Once the last token of the old credential has expired, its public key goes.
	last := managed()
	if kids := last.kids(); !slices.Equal(kids, []string{managedKid}) {
		t.Errorf("published keys %v at the end, want only %s", kids, managedKid)
	}
	if !last.active(newToken) {
		t.Error("the last step makes the tokens of the managed key invalid")
	}
	if last.active(oldToken) {
		t.Error("a token of the removed key is still accepted")
	}
	last.verify(last.issue())
}

func allRecords(t *testing.T, records keymgmt.RecordStore) []*keymgmt.Record {
	t.Helper()
	list, err := records.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// retire withdraws the keys that match and answers how many it changed.
func retire(t *testing.T, records keymgmt.RecordStore, matches func(*keymgmt.Record) bool) int {
	t.Helper()
	changed := 0
	for _, record := range allRecords(t, records) {
		for record.Phase != keymgmt.PhaseRetired && matches(record) {
			version := record.Version
			record.Phase = keymgmt.PhaseRetired
			err := records.Update(context.Background(), record, version)
			if err == nil {
				changed++
				break
			}
			if !errors.Is(err, keymgmt.ErrVersionConflict) {
				t.Fatal(err)
			}
			if record, err = records.Get(context.Background(), record.Handle); err != nil {
				t.Fatal(err)
			}
		}
	}
	return changed
}

// removeRetired deletes withdrawn records once no instance can still read them.
func removeRetired(t *testing.T, records keymgmt.RecordStore, clock *keyFlowClock) {
	t.Helper()
	clock.advance(5*time.Minute + 10*time.Second)
	for _, record := range allRecords(t, records) {
		if record.Phase == keymgmt.PhaseRetired {
			if err := records.Delete(context.Background(), record.Handle); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestWithdrawEveryKeyAfterTheProtectionKeyLeaked goes through the documented
// steps for a leaked data protection key or key store, for a store that holds a
// retained, an active and a candidate key.
func TestWithdrawEveryKeyAfterTheProtectionKeyLeaked(t *testing.T) {
	t.Parallel()

	for name, autoCreate := range map[string]bool{"creating keys": true, "AutoCreate off": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newKeyFlowClock()
			records := keymgmt.NewMemoryRecordStore()
			start := func(fill byte, create bool) *keyFlowServer {
				return startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(fill), clock, es256Keys, func(options *config_options.KeyManagementOptions) {
					options.AutoCreate = &create
					options.RetentionDuration = 90 * 24 * time.Hour
				}))
			}
			seeding := start(1, true)
			phases := map[keymgmt.Phase]bool{}
			for step := 0; !phases[keymgmt.PhaseActive] || !phases[keymgmt.PhaseCandidate] || !phases[keymgmt.PhaseRetained]; step++ {
				if step > 400 {
					t.Fatalf("the store never held every kind of key, at last %v", phases)
				}
				clock.advance(12 * time.Hour)
				seeding.issue()
				clear(phases)
				for _, record := range allRecords(t, records) {
					phases[record.Phase] = true
				}
			}
			seeding.stop()
			old := []*keyFlowServer{start(1, autoCreate), start(1, autoCreate)}
			stolen := old[0].issue()

			// Every key the store held is in danger.
			leaked := map[string]bool{}
			for _, record := range allRecords(t, records) {
				leaked[record.PublicID] = true
			}

			// Make sure there is a successor: replace the protection key on every
			// instance and stop the old ones before anything is withdrawn.
			if !autoCreate {
				successor := newHostManager(t, records, dataProtectionKeyOf(2), clock)
				if _, err := successor.SigningCandidates(context.Background()); err != nil {
					t.Fatalf("create the successor: %v", err)
				}
				if err := successor.Close(); err != nil {
					t.Fatal(err)
				}
			}
			replaced := []*keyFlowServer{start(2, autoCreate), start(2, autoCreate)}
			for _, s := range old {
				s.stop()
			}
			successorKid, _ := signedWith(t, replaced[0].issue())
			if leaked[successorKid] {
				t.Fatal("the new instances sign with a key in danger")
			}
			if kid, _ := signedWith(t, replaced[1].issue()); kid != successorKid {
				t.Fatalf("the new instances sign with %s and %s", successorKid, kid)
			}

			// Withdraw everything but the successor, and look again.
			inDanger := func(record *keymgmt.Record) bool { return leaked[record.PublicID] }
			if retire(t, records, inDanger) == 0 {
				t.Fatal("nothing was withdrawn")
			}
			if left := retire(t, records, inDanger); left != 0 {
				t.Fatalf("%d keys were missed", left)
			}

			// Restart, which drops the former snapshots.
			for _, s := range replaced {
				s.stop()
			}
			for range 2 {
				s := start(2, autoCreate)
				if s.active(stolen) {
					t.Error("a token of a withdrawn key is still accepted")
				}
				if kids := s.kids(); !slices.Equal(kids, []string{successorKid}) {
					t.Errorf("published keys %v, want only %s", kids, successorKid)
				}
				token := s.issue()
				if kid, _ := signedWith(t, token); kid != successorKid {
					t.Errorf("signing with %s, want %s", kid, successorKid)
				}
				s.verify(token)
			}

			removeRetired(t, records, clock)
			last := start(2, autoCreate)
			last.verify(last.issue())
			if kids := last.kids(); !slices.Equal(kids, []string{successorKid}) {
				t.Errorf("published keys %v after the cleanup, want only %s", kids, successorKid)
			}
		})
	}
}

// TestWithdrawOneLeakedKey goes through the documented steps for a single leaked
// private key.
func TestWithdrawOneLeakedKey(t *testing.T) {
	t.Parallel()

	for name, autoCreate := range map[string]bool{"creating keys": true, "AutoCreate off": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newKeyFlowClock()
			records := keymgmt.NewMemoryRecordStore()
			start := func(create bool) *keyFlowServer {
				return startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), clock, es256Keys, func(options *config_options.KeyManagementOptions) {
					options.AutoCreate = &create
				}))
			}
			seeding := start(true)
			stolen := seeding.issue()
			seeding.stop()
			leakedKid, _ := signedWith(t, stolen)
			running := start(autoCreate)
			if !running.active(stolen) {
				t.Fatal("the token is refused before its key is withdrawn")
			}

			if got := retire(t, records, func(record *keymgmt.Record) bool { return record.PublicID == leakedKid }); got != 1 {
				t.Fatalf("withdrew %d keys, want 1", got)
			}
			if !autoCreate {
				// The successor can only be created now; signing stops until then.
				clock.advance(6 * time.Minute)
				if status, _ := running.requestToken(); status == http.StatusOK {
					t.Error("a token was issued without a key")
				}
				successor := newHostManager(t, records, dataProtectionKeyOf(1), clock)
				if _, err := successor.SigningCandidates(context.Background()); err != nil {
					t.Fatalf("create the successor: %v", err)
				}
				if err := successor.Close(); err != nil {
					t.Fatal(err)
				}
			}
			running.stop()

			restarted := start(autoCreate)
			token := restarted.issue()
			if kid, _ := signedWith(t, token); kid == leakedKid {
				t.Error("still signing with the withdrawn key")
			}
			restarted.verify(token)
			if restarted.active(stolen) {
				t.Error("a token of the withdrawn key is still accepted")
			}
			if kids := restarted.kids(); slices.Contains(kids, leakedKid) || len(kids) != 1 {
				t.Errorf("published keys %v, want only the successor", kids)
			}
			removeRetired(t, records, clock)
			restarted.verify(restarted.issue())
			if left := len(allRecords(t, records)); left != 1 {
				t.Errorf("%d records left, want 1", left)
			}
		})
	}
}

func TestDisabledKeyManagementStillExportsPublicKeys(t *testing.T) {
	t.Parallel()

	records := keymgmt.NewMemoryRecordStore()
	enabled := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil, es256Keys))
	kid, _ := signedWith(t, enabled.issue())
	enabled.stop()

	root, err := di.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	manager := root.Ptr_Manager()
	if keys, err := manager.ExportValidationMaterial(context.Background()); !errors.Is(err, keymgmt.ErrConfiguration) || keys != nil {
		t.Errorf("export before Freeze = %v, %v; want ErrConfiguration", keys, err)
	}
	cfg := root.ServerConfig()
	cfg.SetLogger(slog.New(slog.DiscardHandler))
	cfg.AllowInMemoryFallback()
	cfg.SetRecordStore(records)
	cfg.Freeze()
	keys, err := manager.ExportValidationMaterial(context.Background())
	if err != nil || len(keys) != 1 || keys[0].KeyId != kid {
		t.Errorf("export while disabled = %v, %v; want the key %s", keys, err, kid)
	}
	if manager.Enabled() {
		t.Error("the manager is enabled")
	}
	for name, call := range map[string]func() (int, error){
		"SigningCandidates": func() (int, error) { got, err := manager.SigningCandidates(context.Background()); return len(got), err },
		"ValidationKeys":    func() (int, error) { got, err := manager.ValidationKeys(context.Background()); return len(got), err },
	} {
		if count, err := call(); count != 0 || err != nil {
			t.Errorf("%s while disabled = %d, %v; want nothing", name, count, err)
		}
	}
}

func TestOptionsChangedAfterFreezeHaveNoEffect(t *testing.T) {
	t.Parallel()

	t.Run("enabled", func(t *testing.T) {
		t.Parallel()
		s := startKeyFlowServer(t, withKeys(keymgmt.NewMemoryRecordStore(), dataProtectionKeyOf(1), nil, es256Keys))
		s.options.KeyManagement.AllowedAlgorithms[0] = keymgmt.AlgRS256
		s.options.KeyManagement.DefaultAlgorithm = keymgmt.AlgRS256
		s.options.KeyManagement.Enabled = false
		s.root.ServerConfig().Freeze()
		if !s.root.ServerConfig().KeyManagementEnabled() {
			t.Error("KeyManagementEnabled reports a change made after Freeze")
		}
		token := s.issue()
		if _, algorithm := signedWith(t, token); algorithm != "ES256" {
			t.Errorf("signing with %s", algorithm)
		}
		s.options.KeyManagement = nil
		s.root.ServerConfig().Freeze()
		s.verify(s.issue())
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		s := startKeyFlowServer(t, func(*di.ServerConfig, *config_options.WicketOptions) {})
		s.options.KeyManagement.Enabled = true
		s.root.ServerConfig().Freeze()
		if s.root.ServerConfig().KeyManagementEnabled() || s.root.Ptr_Manager().Enabled() {
			t.Error("key management was enabled after Freeze")
		}
		if status, _ := s.requestToken(); status == http.StatusOK {
			t.Error("a token was issued without a signing credential")
		}
	})
}

// closingRecordStore reports its Close.
type closingRecordStore struct {
	keymgmt.RecordStore
	onClose func()
}

func (s *closingRecordStore) Close() error {
	s.onClose()
	return nil
}

func TestClosedRootEndsKeyManagement(t *testing.T) {
	t.Parallel()

	records := &closingRecordStore{RecordStore: keymgmt.NewMemoryRecordStore()}
	s := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil, es256Keys))
	manager := s.root.Ptr_Manager()
	closed := 0
	records.onClose = func() {
		closed++
		if _, err := manager.SigningCandidates(context.Background()); !errors.Is(err, keymgmt.ErrClosed) {
			t.Errorf("the key store was closed before the manager: %v", err)
		}
	}
	token := s.issue()
	service := s.root.NewKeyMaterialService()

	if err := s.root.Close(); err != nil {
		t.Fatalf("close root: %v", err)
	}
	if closed != 1 {
		t.Errorf("the key store was closed %d times, want once", closed)
	}
	if _, err := manager.SigningCandidates(context.Background()); !errors.Is(err, keymgmt.ErrClosed) {
		t.Errorf("SigningCandidates: %v, want ErrClosed", err)
	}
	if _, err := manager.ValidationKeys(context.Background()); !errors.Is(err, keymgmt.ErrClosed) {
		t.Errorf("ValidationKeys: %v, want ErrClosed", err)
	}
	if _, err := manager.ExportValidationMaterial(context.Background()); !errors.Is(err, keymgmt.ErrClosed) {
		t.Errorf("ExportValidationMaterial: %v, want ErrClosed", err)
	}
	if _, err := service.GetSigningCredentials(context.Background(), nil); !errors.Is(err, keymgmt.ErrClosed) {
		t.Errorf("signing after Close: %v, want ErrClosed", err)
	}

	if response, err := http.Get(s.http.URL + "/.well-known/openid-configuration/jwks"); err == nil {
		_ = response.Body.Close()
		if response.StatusCode < http.StatusInternalServerError {
			t.Errorf("the closed server answered %d", response.StatusCode)
		}
	}

	// A new root on the same store takes over.
	records.onClose = func() {}
	next := startKeyFlowServer(t, withKeys(records, dataProtectionKeyOf(1), nil, es256Keys))
	if !next.active(token) {
		t.Error("the next server refuses the token")
	}
}

// Without a key store the keys live in memory: development works without any
// further setting.
func TestKeysInMemoryServeTokens(t *testing.T) {
	t.Parallel()

	for name, protect := range map[string]bool{"encoding only": false, "random data protection key": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := startKeyFlowServer(t, func(cfg *di.ServerConfig, options *config_options.WicketOptions) {
				if protect {
					cfg.EnableDataProtection()
				}
				options.KeyManagement.Enabled = true
				es256Keys(options.KeyManagement)
			})
			s.verify(s.issue())
		})
	}
}
