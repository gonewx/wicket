// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
)

func newAssemblyRoot(t *testing.T) *Root {
	t.Helper()
	root, err := NewRoot()
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	root.ServerConfig().SetLogger(discardFreezeLogger())
	root.ServerConfig().AllowInMemoryFallback()
	return root
}

// UseWicket serves the protocol endpoints whether or not the host opens the
// request scope itself, and passes other requests on with a scope.
func TestUseWicketServesWithoutHostScopeMiddleware(t *testing.T) {
	t.Parallel()

	for name, hostOpensScope := range map[string]bool{"without": false, "with": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := newAssemblyRoot(t)
			root.ServerConfig().Freeze()
			srv, err := server.DefaultServer(root)
			require.NoError(t, err)

			scoped := false
			handler := srv.UseWicket()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scoped = hosting.ScopeFrom(r.Context()) != nil
				w.WriteHeader(http.StatusTeapot)
			}))
			if hostOpensScope {
				handler = hosting.ScopeMiddleware(root)(handler)
			}

			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
			require.Equal(t, http.StatusOK, response.Code)
			require.Contains(t, response.Body.String(), "\"issuer\"")

			response = httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/app", nil))
			require.Equal(t, http.StatusTeapot, response.Code)
			require.True(t, scoped)
		})
	}
}

// Without Freeze none of the startup checks has run, so nothing is served.
func TestUseWicketRefusesAConfigurationThatIsNotFrozen(t *testing.T) {
	t.Parallel()

	root := newAssemblyRoot(t)
	srv, err := server.DefaultServer(root)
	require.NoError(t, err)
	require.PanicsWithValue(t, "server: UseWicket called before ServerConfig.Freeze; the startup checks have not run", func() { srv.UseWicket() })

	root.ServerConfig().Freeze()
	require.NotPanics(t, func() { srv.UseWicket() })
}

// Freeze names the settings without which an assembled server cannot work.
func TestFreezeWarnsAboutIncompleteAssembly(t *testing.T) {
	t.Parallel()

	const (
		noSigning    = "no signing credential"
		noValidation = "no validation key"
		noLoginUrl   = "UserInteraction.LoginUrl is empty"
	)
	signing := []storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(&tokens.SigningCredentials{})}
	validation := []storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore(nil)}
	client := func(grantType string) []*storage_models.Client {
		c := storage_models.NewClient()
		c.ClientId = "client"
		require.NoError(t, c.SetAllowedGrantTypes([]string{grantType}))
		return []*storage_models.Client{c}
	}

	for name, tc := range map[string]struct {
		configure func(*Root)
		want      []string
	}{
		"nothing configured": {configure: func(*Root) {}, want: []string{noSigning}},
		"signing only": {
			configure: func(r *Root) { r.ServerConfig().SetSigningCredentialStores(signing) },
			want:      []string{noValidation},
		},
		"interactive client without a login page": {
			configure: func(r *Root) {
				r.ServerConfig().SetSigningCredentialStores(signing)
				r.ServerConfig().SetValidationKeysStores(validation)
				r.ServerConfig().SetClients(client(wicket.GrantTypeAuthorizationCode))
			},
			want: []string{noLoginUrl},
		},
		"machine client": {
			configure: func(r *Root) {
				r.ServerConfig().SetSigningCredentialStores(signing)
				r.ServerConfig().SetValidationKeysStores(validation)
				r.ServerConfig().SetClients(client(wicket.GrantTypeClientCredentials))
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := newAssemblyRoot(t)
			logs := &bytes.Buffer{}
			root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
			tc.configure(root)
			root.ServerConfig().Freeze()
			for _, message := range []string{noSigning, noValidation, noLoginUrl} {
				want := 0
				for _, w := range tc.want {
					if w == message {
						want = 1
					}
				}
				require.Equal(t, want, strings.Count(logs.String(), message), "%s in %s", message, logs)
			}
		})
	}
}
