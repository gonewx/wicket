// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/clientcert"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/replay"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// highSecurityRoot returns a root whose configuration carries the seams of
// pushed authorization and the replay registry, nothing enabled.
func highSecurityRoot(t *testing.T) (*Root, *ServerConfig) {
	t.Helper()
	root, cfg := newAssertionRoot(t)
	cfg.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
	cfg.SetPushedAuthorizationDataProtectionProvider(flippingProtector{})
	cfg.SetReplayRegistryProvider(func() replay.Registry { return replay.NewMemoryRegistry() })
	return root, cfg
}

// enableHighSecurityPrerequisites enables every feature the profile needs.
func enableHighSecurityPrerequisites(cfg *ServerConfig) {
	cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
	cfg.EnableDPoP(dpop.Options{})
	cfg.EnablePrivateKeyJwt(clientassertion.Options{Issuers: []string{fixedIssuer}})
}

func compliantProfileClient() *storage_models.Client {
	client := storage_models.NewClient()
	client.ClientId = "fapi"
	client.TokenEndpointAuthMethod = wicket.EndpointAuthenticationMethodsPrivateKeyJwt
	client.RequireDPoP = true
	client.AuthorizationCodeLifetime = 60
	client.RedirectUris = []string{"https://client.example/cb"}
	_ = client.SetAllowedGrantTypes(wicket.GrantTypesCode)
	return client
}

func TestHighSecurityProfileIsOffByDefault(t *testing.T) {
	root, cfg := highSecurityRoot(t)
	enableHighSecurityPrerequisites(cfg)
	cfg.Freeze()

	if cfg.HighSecurityProfileEnabled() {
		t.Fatal("profile reported enabled")
	}
	if cfg.AsymmetricRequestObjectsRequired() || cfg.ClientCredentialsAuthenticationRequired() || cfg.PushedAuthorizationRequestsOptions().RequireForAllClients {
		t.Fatal("a tightening is in effect without the profile")
	}
	if got := cfg.PrivateKeyJwtOptions().SigningAlgorithms; !slices.Equal(got, clientassertion.DefaultOptions().SigningAlgorithms) {
		t.Fatalf("private_key_jwt algorithms %v", got)
	}
	if got := cfg.DPoPOptions().SigningAlgorithms; !slices.Equal(got, dpop.DefaultOptions().SigningAlgorithms) {
		t.Fatalf("DPoP algorithms %v", got)
	}
	options := godi.GetRequired[*config_options.WicketOptions](root)
	if options.UseSeeOtherRedirects {
		t.Fatal("303 redirects turned on without the profile")
	}
	var nilConfig *ServerConfig
	if nilConfig.HighSecurityProfileEnabled() {
		t.Fatal("nil configuration reports the profile")
	}
}

func TestHighSecurityProfileEffectiveValues(t *testing.T) {
	orders := map[string]func(*ServerConfig){
		"profile first": func(cfg *ServerConfig) {
			cfg.EnableHighSecurityProfile()
			enableHighSecurityPrerequisites(cfg)
		},
		"profile last": func(cfg *ServerConfig) {
			enableHighSecurityPrerequisites(cfg)
			cfg.EnableHighSecurityProfile()
		},
	}
	for name, declare := range orders {
		t.Run(name, func(t *testing.T) {
			root, cfg := highSecurityRoot(t)
			// The host turned both protocol options off explicitly;
			// Freeze overrides that while the profile is enabled.
			declared := godi.GetRequired[*config_options.WicketOptions](root)
			declared.UseSeeOtherRedirects = false
			declared.EmitIssuerIdentificationResponseParameter = false
			declare(cfg)
			cfg.Freeze()

			if !cfg.AsymmetricRequestObjectsRequired() || !cfg.ClientCredentialsAuthenticationRequired() {
				t.Fatal("hardening options not in effect")
			}
			if !cfg.PushedAuthorizationRequestsOptions().RequireForAllClients {
				t.Fatal("pushed authorization not required")
			}
			if cfg.pushedAuthorizationOptions.RequireForAllClients {
				t.Fatal("the declared options were rewritten")
			}
			clients, _ := storage_memory.NewMemoryClientStore(nil)
			service, err := cfg.pushedAuthorizationService(clients, pushedTestClock{})
			if err != nil || !service.Required(nil) {
				t.Fatalf("service requires pushed authorization: %v", err)
			}
			if got := cfg.PrivateKeyJwtOptions().SigningAlgorithms; !slices.Equal(got, []string{"PS256", "ES256"}) {
				t.Fatalf("private_key_jwt algorithms %v", got)
			}
			if got := cfg.PrivateKeyJwtSigningAlgorithms(); !slices.Equal(got, []string{"PS256", "ES256"}) {
				t.Fatalf("validation algorithms %v", got)
			}
			if got := cfg.DPoPOptions().SigningAlgorithms; !slices.Equal(got, []string{"PS256", "ES256"}) {
				t.Fatalf("DPoP algorithms %v", got)
			}
			options := godi.GetRequired[*config_options.WicketOptions](root)
			if !options.UseSeeOtherRedirects || !options.EmitIssuerIdentificationResponseParameter {
				t.Fatalf("303=%v iss=%v", options.UseSeeOtherRedirects, options.EmitIssuerIdentificationResponseParameter)
			}
		})
	}
}

// The consent answer lifetime stays unbounded without the profile, defaults to
// five minutes with it, and keeps a positive lifetime the host set.
func TestHighSecurityProfileConsentAnswerLifetime(t *testing.T) {
	for name, tt := range map[string]struct {
		enable   bool
		declared time.Duration
		want     time.Duration
	}{
		"profile off":                 {want: 0},
		"profile off keeps host":      {declared: 90 * time.Second, want: 90 * time.Second},
		"profile default":             {enable: true, want: 5 * time.Minute},
		"profile replaces negative":   {enable: true, declared: -time.Second, want: 5 * time.Minute},
		"profile keeps host lifetime": {enable: true, declared: 90 * time.Second, want: 90 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			root, cfg := highSecurityRoot(t)
			options := godi.GetRequired[*config_options.WicketOptions](root)
			if got := options.UserInteraction.ConsentAnswerLifetime; got != 0 {
				t.Fatalf("default lifetime = %v, want 0", got)
			}
			options.UserInteraction.ConsentAnswerLifetime = tt.declared
			enableHighSecurityPrerequisites(cfg)
			if tt.enable {
				cfg.EnableHighSecurityProfile()
			}
			cfg.Freeze()

			if got := options.UserInteraction.ConsentAnswerLifetime; got != tt.want {
				t.Fatalf("lifetime = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHighSecurityProfileFreezeRequirements(t *testing.T) {
	cases := map[string]struct {
		declare func(*ServerConfig)
		want    []string
		absent  []string
	}{
		"nothing enabled": {
			declare: func(*ServerConfig) {},
			want:    []string{"pushed authorization requests are not enabled", "no sender constraint", "no asymmetric client authentication"},
		},
		"pushed authorization only": {
			declare: func(cfg *ServerConfig) { cfg.EnablePushedAuthorizationRequests(pushedauth.Options{}) },
			want:    []string{"no sender constraint", "no asymmetric client authentication"},
			absent:  []string{"pushed authorization requests are not enabled"},
		},
		"request_uri lifetime of 600 seconds": {
			declare: func(cfg *ServerConfig) {
				enableHighSecurityPrerequisites(cfg)
				cfg.EnablePushedAuthorizationRequests(pushedauth.Options{RequestUriLifetime: 600 * time.Second})
			},
			want: []string{"request_uri lifetime 10m0s is not below 10m0s"},
		},
		"private_key_jwt with RS256 only": {
			declare: func(cfg *ServerConfig) {
				enableHighSecurityPrerequisites(cfg)
				cfg.EnablePrivateKeyJwt(clientassertion.Options{SigningAlgorithms: []string{"RS256"}})
			},
			want: []string{"private_key_jwt accepts neither PS256 nor ES256"},
		},
		"DPoP with RS256 only": {
			declare: func(cfg *ServerConfig) {
				enableHighSecurityPrerequisites(cfg)
				cfg.EnableDPoP(dpop.Options{SigningAlgorithms: []string{"RS256"}})
			},
			want: []string{"DPoP accepts neither PS256 nor ES256"},
		},
		"static client with a shared secret": {
			declare: func(cfg *ServerConfig) {
				enableHighSecurityPrerequisites(cfg)
				shared := compliantProfileClient()
				shared.ClientId = "shared"
				shared.TokenEndpointAuthMethod = ""
				cfg.SetClients([]*storage_models.Client{compliantProfileClient(), shared})
			},
			want:   []string{`client "shared" conflicts with the profile: token endpoint authentication method`},
			absent: []string{`client "fapi"`},
		},
		"static client with RS256 assertions only": {
			declare: func(cfg *ServerConfig) {
				enableHighSecurityPrerequisites(cfg)
				rs256 := compliantProfileClient()
				rs256.ClientId = "rs256"
				rs256.TokenEndpointAuthSigningAlgorithms = []string{"RS256"}
				cfg.SetClients([]*storage_models.Client{compliantProfileClient(), rs256})
			},
			want:   []string{`client "rs256" conflicts with the profile: client lists a token endpoint authentication signing algorithm the server does not accept`},
			absent: []string{`client "fapi"`},
		},
		"static tls client listing ES256": {
			declare: func(cfg *ServerConfig) {
				enableHighSecurityPrerequisites(cfg)
				cfg.EnableClientCertificateAuthentication(clientcert.Options{})
				tls := compliantProfileClient()
				tls.ClientId = "tls"
				tls.TokenEndpointAuthMethod = wicket.EndpointAuthenticationMethodsTlsClientAuth
				tls.TokenEndpointAuthSigningAlgorithms = []string{"ES256"}
				cfg.SetClients([]*storage_models.Client{compliantProfileClient(), tls})
			},
			want:   []string{`client "tls" conflicts with the profile: `, "does not use private_key_jwt"},
			absent: []string{`client "fapi"`, "token endpoint authentication method"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, cfg := highSecurityRoot(t)
			cfg.EnableHighSecurityProfile()
			tc.declare(cfg)
			text := panicText(t, cfg.Freeze)
			if !strings.HasPrefix(text, "high security profile cannot be served: ") {
				t.Fatalf("panic text %q", text)
			}
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Fatalf("panic text %q lacks %q", text, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(text, absent) {
					t.Fatalf("panic text %q holds %q", text, absent)
				}
			}
		})
	}
	t.Run("mutual TLS serves both prerequisites", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		cfg.EnableHighSecurityProfile()
		cfg.EnablePushedAuthorizationRequests(pushedauth.Options{})
		cfg.EnableClientCertificateAuthentication(clientcert.Options{})
		cfg.Freeze()
	})
	t.Run("compliant static client", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		cfg.EnableHighSecurityProfile()
		enableHighSecurityPrerequisites(cfg)
		es256 := compliantProfileClient()
		es256.ClientId = "es256"
		es256.TokenEndpointAuthSigningAlgorithms = []string{"ES256"}
		cfg.SetClients([]*storage_models.Client{compliantProfileClient(), es256})
		cfg.Freeze()
	})
	t.Run("RS256 static client without the profile", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		enableHighSecurityPrerequisites(cfg)
		rs256 := compliantProfileClient()
		rs256.TokenEndpointAuthSigningAlgorithms = []string{"RS256"}
		cfg.SetClients([]*storage_models.Client{rs256})
		cfg.Freeze()
	})
	t.Run("enabling after Freeze", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		cfg.Freeze()
		text := panicText(t, cfg.EnableHighSecurityProfile)
		if !strings.Contains(text, "EnableHighSecurityProfile") || !strings.Contains(text, "after Freeze") {
			t.Fatalf("panic text %q", text)
		}
	})
}

// fixedSigningCredentialStore hands out one signing credential, or fails.
type fixedSigningCredentialStore struct {
	credential *tokens.SigningCredentials
	err        error
}

func (s fixedSigningCredentialStore) GetSigningCredentials(context.Context) (*tokens.SigningCredentials, error) {
	return s.credential, s.err
}

func signingCredentialOf(algorithm string) *tokens.SigningCredentials {
	return credentialOf("k-"+algorithm, algorithm, signingKeyFor(algorithm))
}

func TestHighSecurityProfileSigningCredentials(t *testing.T) {
	const secretText = "vault token sk-0123456789"
	cases := map[string]struct {
		stores        []storage.SigningCredentialStore
		keyManagement func(*config_options.KeyManagementOptions)
		// failsWith lists the texts of the panic; nil means Freeze succeeds.
		failsWith []string
		absent    []string
		// prefix starts the panic text; empty means that of the profile.
		prefix string
	}{
		"host ES256 credential": {stores: []storage.SigningCredentialStore{fixedSigningCredentialStore{credential: signingCredentialOf("ES256")}}},
		"host PS256 credential": {stores: []storage.SigningCredentialStore{fixedSigningCredentialStore{credential: signingCredentialOf("PS256")}}},
		"no signing material":   {},
		"nil credential":        {stores: []storage.SigningCredentialStore{fixedSigningCredentialStore{}}},
		"nil store": {
			stores:    []storage.SigningCredentialStore{nil, fixedSigningCredentialStore{}},
			prefix:    unusableCredentialsText,
			failsWith: []string{"signing credential store 0 is nil"},
		},
		"host RS256 credential": {
			stores:    []storage.SigningCredentialStore{fixedSigningCredentialStore{credential: signingCredentialOf("ES256")}, fixedSigningCredentialStore{credential: signingCredentialOf("RS256")}},
			failsWith: []string{`the signing credential of store 1 uses the algorithm "RS256"`},
			absent:    []string{"store 0"},
		},
		"host store error": {
			stores:    []storage.SigningCredentialStore{fixedSigningCredentialStore{err: errors.New(secretText)}},
			failsWith: []string{"signing credential store 0 could not be read"},
			absent:    []string{secretText},
		},
		"automatic keys with the defaults": {
			keyManagement: func(*config_options.KeyManagementOptions) {},
			failsWith:     []string{"automatic key management allows the signing algorithm RS256"},
		},
		"automatic ES256 keys beside a host store": {
			stores: []storage.SigningCredentialStore{fixedSigningCredentialStore{credential: signingCredentialOf("ES256")}},
			keyManagement: func(options *config_options.KeyManagementOptions) {
				options.AllowedAlgorithms = []string{"ES256"}
				options.DefaultAlgorithm = "ES256"
			},
			prefix:    "key management cannot be served: ",
			failsWith: []string{"signing credential stores are configured as well", "remove them", "set KeyManagement.Enabled to false"},
		},
		"automatic ES256 keys": {
			keyManagement: func(options *config_options.KeyManagementOptions) {
				options.AllowedAlgorithms = []string{"ES256"}
				options.DefaultAlgorithm = "ES256"
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, cfg := highSecurityRoot(t)
			cfg.EnableHighSecurityProfile()
			enableHighSecurityPrerequisites(cfg)
			if tc.stores != nil {
				cfg.SetSigningCredentialStores(tc.stores)
			}
			if tc.keyManagement != nil {
				options := godi.GetRequired[*config_options.WicketOptions](root)
				options.KeyManagement.Enabled = true
				tc.keyManagement(options.KeyManagement)
			}
			if tc.failsWith == nil {
				cfg.Freeze()
				if tc.keyManagement != nil {
					candidates, err := root.Ptr_Manager().SigningCandidates(context.Background())
					if err != nil || len(candidates) != 1 || candidates[0].Credential.Algorithm != "ES256" {
						t.Fatalf("signing candidates = %v, %v; want one ES256 key", candidates, err)
					}
				}
				return
			}
			text := panicText(t, cfg.Freeze)
			if !strings.HasPrefix(text, cmp.Or(tc.prefix, "high security profile cannot be served: ")) {
				t.Fatalf("panic text %q", text)
			}
			for _, want := range tc.failsWith {
				if !strings.Contains(text, want) {
					t.Fatalf("panic text %q lacks %q", text, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(text, absent) {
					t.Fatalf("panic text %q holds %q", text, absent)
				}
			}
		})
	}

	t.Run("reported with the other deficiencies at once", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		cfg.EnableHighSecurityProfile()
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{fixedSigningCredentialStore{credential: signingCredentialOf("RS256")}})
		text := panicText(t, cfg.Freeze)
		if !strings.HasPrefix(text, "high security profile cannot be served: ") || strings.Count(text, "high security profile cannot be served") != 1 {
			t.Fatalf("panic text %q", text)
		}
		for _, want := range []string{"pushed authorization requests are not enabled", `"RS256"`} {
			if !strings.Contains(text, want) {
				t.Fatalf("panic text %q lacks %q", text, want)
			}
		}
	})
	t.Run("RS256 credential without the profile", func(t *testing.T) {
		_, cfg := highSecurityRoot(t)
		enableHighSecurityPrerequisites(cfg)
		cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{fixedSigningCredentialStore{credential: signingCredentialOf("RS256")}})
		cfg.Freeze()
	})
}

func TestHighSecurityProfileNarrowsRequestObjectAlgorithms(t *testing.T) {
	cases := map[string]struct {
		declare func(*ServerConfig)
		want    []string
	}{
		"profile": {
			declare: func(cfg *ServerConfig) {
				cfg.EnableHighSecurityProfile()
				enableHighSecurityPrerequisites(cfg)
			},
			want: []string{"PS256", "ES256"},
		},
		"asymmetric request objects only": {
			declare: func(cfg *ServerConfig) { cfg.RequireAsymmetricRequestObjects() },
			want:    validators_impl.AsymmetricRequestObjectSigningAlgorithms(),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root, cfg := highSecurityRoot(t)
			tc.declare(cfg)
			cfg.Freeze()
			decorator, ok := godi.GetRequired[validators.JwtRequestValidator](root).(*validators_impl.AsymmetricRequestObjectValidator)
			if !ok {
				t.Fatalf("request object validator is %T", godi.GetRequired[validators.JwtRequestValidator](root))
			}
			if got := decorator.Algorithms(); !slices.Equal(got, tc.want) {
				t.Fatalf("algorithms = %v, want %v", got, tc.want)
			}
		})
	}
}
