// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/storage"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

const (
	unmetClientText        = "requests for its identity tokens fail until a key of it exists"
	unknownCredentialsText = "the signing credentials could not be read, so neither their keys, the algorithm lists nor the default credential were checked"
	unmetResourceText      = "requests for its JWT access tokens (not reference tokens) fail until a key of it exists"
)

// signingStoreFunc is a signing credential store of the host.
type signingStoreFunc func(context.Context) (*tokens.SigningCredentials, error)

func (f signingStoreFunc) GetSigningCredentials(ctx context.Context) (*tokens.SigningCredentials, error) {
	return f(ctx)
}

func signingStoresOf(credentials ...*tokens.SigningCredentials) []storage.SigningCredentialStore {
	var out []storage.SigningCredentialStore
	for _, credential := range credentials {
		out = append(out, fixedSigningCredentialStore{credential: credential})
	}
	return out
}

func clientListing(id string, algorithms ...string) *storage_models.Client {
	client := storage_models.NewClient()
	client.ClientId = id
	client.AllowedIdentityTokenSigningAlgorithms = algorithms
	return client
}

// linesWith returns the lines of log that hold every one of parts.
func linesWith(log string, parts ...string) []string {
	var out []string
	for line := range strings.Lines(log) {
		if !slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(line, part) }) {
			out = append(out, line)
		}
	}
	return out
}

func TestFreezeNamesClientsNoCredentialOfTheHostServes(t *testing.T) {
	t.Parallel()

	rs256, es256 := signingCredentialOf("RS256"), signingCredentialOf("ES256")
	failing := signingStoreFunc(func(context.Context) (*tokens.SigningCredentials, error) { return nil, errors.New("down") })
	for name, tc := range map[string]struct {
		stores []storage.SigningCredentialStore
		listed []string
		// available is what the warning says; empty means no warning.
		available string
	}{
		"no credential matches":        {stores: signingStoresOf(rs256, es256), listed: []string{"ES384", "PS256"}, available: "available=\"[RS256 ES256]\""},
		"no store holds a credential":  {stores: signingStoresOf(nil), listed: []string{"ES384"}, available: "available=[]"},
		"the second credential serves": {stores: signingStoresOf(rs256, es256), listed: []string{"ES256"}},
		"no list":                      {stores: signingStoresOf(rs256)},
		"an empty entry":               {stores: signingStoresOf(rs256), listed: []string{""}},
		"a store fails":                {stores: append(signingStoresOf(rs256), failing), listed: []string{"ES384"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, cfg, out := newDataProtectionRoot(t)
			cfg.SetSigningCredentialStores(tc.stores)
			cfg.SetClients([]*storage_models.Client{nil, clientListing("anything"), clientListing("listing", tc.listed...)})
			cfg.Freeze()

			warnings := linesWith(out.String(), "level=WARN", unmetClientText)
			if tc.available == "" {
				if len(warnings) != 0 {
					t.Fatalf("warnings %v, want none", warnings)
				}
				return
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], "clientId=listing") || !strings.Contains(warnings[0], tc.available) {
				t.Fatalf("warnings %v, want one about the client listing with %s", warnings, tc.available)
			}
			for _, algorithm := range tc.listed {
				if !strings.Contains(warnings[0], algorithm) {
					t.Errorf("warning %q lacks the required %s", warnings[0], algorithm)
				}
			}
		})
	}
}

// Without a word the host would take the missing warnings for a good sign.
func TestFreezeSaysThatTheSigningCredentialsAreUnknown(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err       error
		errorType string
		listed    []string
	}{
		"the store fails":        {errors.New("dial db: password=hunter2"), "errorType=*errors.errorString", []string{"ES384"}},
		"the store gives up":     {context.DeadlineExceeded, "errorType=context.deadlineExceededError", []string{"ES384"}},
		"the store answers both": {errors.Join(errors.New("password=hunter2"), context.Canceled), "errorType=", []string{"ES384"}},
		"nothing has a list":     {errors.New("dial db: password=hunter2"), "errorType=*errors.errorString", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, cfg, out := newDataProtectionRoot(t)
			failing := signingStoreFunc(func(context.Context) (*tokens.SigningCredentials, error) { return signingCredentialOf("RS256"), tc.err })
			cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{failing, failing})
			cfg.SetClients([]*storage_models.Client{clientListing("listing", tc.listed...), clientListing("another", tc.listed...)})
			cfg.Freeze()

			if lines := linesWith(out.String(), "level=WARN", unknownCredentialsText); len(lines) != 1 || !strings.Contains(lines[0], tc.errorType) {
				t.Errorf("warnings %v, want one with %s", lines, tc.errorType)
			}
			if strings.Contains(out.String(), "hunter2") || strings.Contains(out.String(), unmetClientText) {
				t.Errorf("the log holds the text of the error or a judgement: %s", out)
			}
		})
	}
}

func TestFreezeNamesApiResourcesNoCredentialOfTheHostServes(t *testing.T) {
	t.Parallel()

	resource := func(name string, algorithms ...string) *storage_models.ApiResource {
		r := storage_models.NewApiResource()
		r.Name = name
		r.AllowedAccessTokenSigningAlgorithms = algorithms
		return r
	}
	_, cfg, out := newDataProtectionRoot(t)
	cfg.SetSigningCredentialStores(signingStoresOf(signingCredentialOf("RS256")))
	// Lists that disagree are fine as long as nobody needs one token for both.
	cfg.SetApiResources([]*storage_models.ApiResource{nil, {}, resource("any", ""), resource("fits", "RS256"), resource("unmet", "ES384"), resource("unmet too", "PS256")})
	cfg.Freeze()

	if warnings := linesWith(out.String(), "level=WARN", unmetResourceText); len(warnings) != 2 ||
		!strings.Contains(warnings[0], "apiResource=unmet required=[ES384] available=[RS256]") ||
		!strings.Contains(warnings[1], "apiResource=\"unmet too\" required=[PS256] available=[RS256]") {
		t.Errorf("warnings %v, want one for each unmet API resource", warnings)
	}
}

func TestFreezeNamesAChangedDefaultCredential(t *testing.T) {
	t.Parallel()

	const (
		changedText = "msg=\"the signing credential of the first store signs by default; up to v0.23.0 it was the one with the smallest key id. Make sure its public key is published\""
		severalText = "defaultAlgorithm="
	)
	of := func(algorithm, kid string) *tokens.SigningCredentials {
		return credentialOf(kid, algorithm, signingKeyFor(algorithm))
	}
	for name, tc := range map[string]struct {
		credentials []*tokens.SigningCredentials
		highSecure  bool
		// changed holds the attributes of the warning; empty means none.
		changed string
		// several is the default algorithm the notice names; empty means none.
		several string
	}{
		"one credential":          {credentials: []*tokens.SigningCredentials{of("RS256", "b")}},
		"the order agrees":        {credentials: []*tokens.SigningCredentials{of("RS256", "a"), of("RS256", "b")}},
		"another key id":          {credentials: []*tokens.SigningCredentials{of("RS256", "b"), of("RS256", "c"), of("RS256", "a")}, changed: "kid=b algorithm=RS256 formerKid=a formerAlgorithm=RS256"},
		"another algorithm":       {credentials: []*tokens.SigningCredentials{of("RS256", "b"), of("ES256", "a")}, changed: "kid=b algorithm=RS256 formerKid=a formerAlgorithm=ES256", several: "RS256"},
		"no key id":               {credentials: []*tokens.SigningCredentials{of("RS256", "b"), of("RS256", "")}, changed: "kid=b algorithm=RS256 formerKid=\"\" formerAlgorithm=RS256"},
		"several, order agrees":   {credentials: []*tokens.SigningCredentials{of("ES256", "a"), of("RS256", "b")}, several: "ES256"},
		"profile leaves one over": {credentials: []*tokens.SigningCredentials{of("PS256", "b"), of("RS256", "a")}, highSecure: true},
		"no credential at all":    {credentials: []*tokens.SigningCredentials{nil, nil}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, cfg, out := newDataProtectionRoot(t)
			credentials := signingStoresOf(tc.credentials...)
			logger, buffer := bufferLogger(slog.LevelDebug)
			if tc.highSecure {
				// Freeze has more to ask of a server with the profile.
				cfg.EnableHighSecurityProfile()
				cfg.SetSigningCredentialStores(credentials)
				cfg.warnSigningAlgorithms(logger, keymgmt.Config{}, cfg.readHostSigningCredentials(keymgmt.Config{}))
				out = buffer
			} else {
				cfg.SetSigningCredentialStores(credentials)
				cfg.Freeze()
			}
			changed := linesWith(out.String(), "level=WARN", changedText)
			if tc.changed == "" && len(changed) != 0 || tc.changed != "" && (len(changed) != 1 || !strings.Contains(changed[0], tc.changed)) {
				t.Errorf("warnings %v, want one with %q", changed, tc.changed)
			}
			several := linesWith(out.String(), "level=INFO", severalText)
			if tc.several == "" && len(several) != 0 || tc.several != "" && (len(several) != 1 || !strings.Contains(several[0], severalText+tc.several+" ")) {
				t.Errorf("notices %v, want one about %q", several, tc.several)
			}
		})
	}
}

// The credentials are read once, for the check of the keys, whether or not there
// is anything to compare.
func TestFreezeReadsEverySigningStoreOnce(t *testing.T) {
	t.Parallel()

	for name, configure := range map[string]func(*ServerConfig){
		"nothing to compare": func(cfg *ServerConfig) {
			cfg.SetClients([]*storage_models.Client{clientListing("anything"), clientListing("empty entry", "")})
		},
		"a list": func(cfg *ServerConfig) {
			cfg.SetClients([]*storage_models.Client{clientListing("listing", "ES384")})
		},
		"high security profile": func(cfg *ServerConfig) {
			cfg.EnableHighSecurityProfile()
			enableHighSecurityPrerequisites(cfg)
		},
	} {
		_, cfg := highSecurityRoot(t)
		cfg.SetLogger(discardFreezeLogger())
		configure(cfg)
		stores := []*countingSigningStore{{}, {}}
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{stores[0], stores[1]})
		cfg.Freeze()
		for i, store := range stores {
			if reads := store.reads.Load(); reads != 1 {
				t.Errorf("%s: store %d was read %d times, want once", name, i, reads)
			}
		}
	}
}

// countingSigningStore counts how often its credential is read.
type countingSigningStore struct{ reads atomic.Int32 }

func (s *countingSigningStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	s.reads.Add(1)
	return signingCredentialOf("ES256"), nil
}

func TestAStoreThatDoesNotAnswerIsGivenUp(t *testing.T) {
	t.Parallel()

	hanging := signingStoreFunc(func(ctx context.Context) (*tokens.SigningCredentials, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	stores := append(signingStoresOf(signingCredentialOf("RS256")), hanging)
	reads := readSigningCredentials(stores, 20*time.Millisecond)
	if len(reads) != 2 || reads[0].err != nil || reads[0].credential == nil || !errors.Is(reads[1].err, context.DeadlineExceeded) {
		t.Errorf("read %+v; want a credential and the end of the time limit", reads)
	}
}

func TestFreezeLimitsHowLongItWaitsForASigningStore(t *testing.T) {
	t.Parallel()

	_, cfg, out := newDataProtectionRoot(t)
	reads := 0
	cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{signingStoreFunc(func(ctx context.Context) (*tokens.SigningCredentials, error) {
		reads++
		deadline, limited := ctx.Deadline()
		if !limited || time.Until(deadline) > 5*time.Second {
			t.Errorf("deadline %v, %v; want one at most five seconds ahead", deadline, limited)
		}
		return signingCredentialOf("RS256"), nil
	})})
	cfg.SetClients([]*storage_models.Client{clientListing("listing", "ES384"), clientListing("another", "ES384")})
	cfg.Freeze()
	if reads != 1 {
		t.Errorf("the store was read %d times, want once", reads)
	}
	if n := len(linesWith(out.String(), unmetClientText)); n != 2 {
		t.Errorf("%d warnings, want 2: %s", n, out)
	}
}
