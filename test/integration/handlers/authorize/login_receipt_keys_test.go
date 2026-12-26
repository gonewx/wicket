// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/gonewx/godi"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/keymgmt"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/storage"
	storage_impl "github.com/gonewx/wicket/storage/impl"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func TestReceiptThatCannotBeSigned(t *testing.T) {
	t.Parallel()
	failures := map[string]func(k *sceneKeys){
		"signing fails":           func(k *sceneKeys) { k.signErr = errors.New("signature service unavailable") },
		"store without a key":     func(k *sceneKeys) { k.credential = nil },
		"key is not published":    func(k *sceneKeys) { k.published = k.published[1:] },
		"published keys not read": func(k *sceneKeys) { k.published, k.publishErr = nil, errors.New("keys unavailable") },
	}
	for name, fail := range failures {
		for _, form := range requestForms {
			t.Run(name+"/"+string(form), func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
					a := require.New(t)
					// The key in use is the first, another one is published.
					s.keys.rotate(t, "second")
					first, second := s.keys.published[0], s.keys.published[1]
					s.keys.set(func() { s.keys.published = []*models.SecurityKeyInfo{second, first} })
					credential, published := s.keys.credential, s.keys.published

					s.authenticate("alice")
					time.Sleep(2 * time.Minute)
					login := s.address(loginParameters(promptParameter, "login"))
					created := s.address(loginParameters(promptParameter, "create"))
					s.keys.set(func() { fail(s.keys) })
					for _, target := range []string{login, created} {
						answered := s.open(target)
						a.Equal(http.StatusInternalServerError, answered.status)
						a.Empty(answered.page)
					}
					a.NotEmpty(s.logs.find(slog.LevelError, "receipt"))

					s.keys.set(func() {
						s.keys.signErr, s.keys.publishErr = nil, nil
						s.keys.credential, s.keys.published = credential, published
					})
					entered := s.open(login)
					s.requirePage(entered, "login")
					s.requirePage(s.open(created), "register")
					time.Sleep(time.Second)
					s.authenticate("alice")
					s.requireCode(s.open(entered.returnUrl))
				})
			})
		}
	}
}

// TestPublishedKeysUnavailableOnReturn: a failure of the server is not an
// answer to the client, and the same address works afterwards.
func TestPublishedKeysUnavailableOnReturn(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				entered := s.startAtLogin(loginParameters(promptParameter, "login"))
				s.authenticate("alice")
				published := s.keys.published
				s.keys.set(func() { s.keys.published, s.keys.publishErr = nil, errors.New("keys unavailable") })
				require.Equal(t, http.StatusInternalServerError, s.open(entered.returnUrl).status)
				s.keys.set(func() { s.keys.published, s.keys.publishErr = published, nil })
				s.requireCode(s.open(entered.returnUrl))
			})
		})
	}
}

// TestPublishedKeysUnavailableForARecentSession: the session would do without
// the receipt, but whether the receipt is good is not known.
func TestPublishedKeysUnavailableForARecentSession(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				entered := s.startAtLogin(loginParameters(maxAgeParameter, "60"))
				s.authenticate("alice")
				s.keys.set(func() { s.keys.publishErr = errors.New("keys unavailable") })
				require.Equal(t, http.StatusInternalServerError, s.open(entered.returnUrl).status)
				s.keys.set(func() { s.keys.publishErr = nil })
				s.requireCode(s.open(entered.returnUrl))
			})
		})
	}
}

func TestReceiptAfterKeyRotation(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		login := loginParameters(promptParameter, "login")
		entered := s.startAtLogin(login)
		s.keys.rotate(t, "second")
		s.authenticate("alice")
		s.requireCode(s.open(entered.returnUrl))

		entered = s.startAtLogin(login)
		s.keys.rotate(t, "third")
		s.keys.set(func() { s.keys.published = s.keys.published[2:] })
		time.Sleep(time.Second)
		s.authenticate("alice")
		s.requireLoginRequired(s.open(entered.returnUrl))
		state, _ := s.lastRefusal()
		require.Equal(t, "not verified", state)
	})
}

func referenceTokens(c *storage_models.Client) { c.AccessTokenType = wicket.AccessTokenTypeReference }

func apiOnly(extra url.Values) url.Values {
	values := url.Values{wicket.AuthorizeRequestScope: {"api"}}
	for key, list := range extra {
		values[key] = list
	}
	return values
}

func TestServerWithoutSigningCredentials(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form, noKeySource: true, client: referenceTokens}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				warned := s.logs.find(slog.LevelWarn, "signing credential")
				a.Len(warned, 1)
				a.Contains(warned[0].message, "restart")
				for _, requirement := range loginRequirements {
					s.authenticate("alice")
					time.Sleep(2 * time.Minute)
					s.requireLoginRequired(s.open(s.startAtLogin(apiOnly(requirement.extra)).returnUrl))
					entered := s.startAtLogin(apiOnly(requirement.extra))
					time.Sleep(time.Second)
					s.authenticate("alice")
					answered := s.open(entered.returnUrl)
					s.requireCode(answered)
					a.Nil(s.redeem(answered.code))
				}
			})
		})
	}
}

// TestTwoServersWithoutSigningCredentials: a login has to stay on the
// instance it started on.
func TestTwoServersWithoutSigningCredentials(t *testing.T) {
	t.Parallel()
	for _, requirement := range loginRequirements {
		t.Run(requirement.name, func(t *testing.T) {
			t.Parallel()
			codes := storage_impl.NewAuthorizationCodeStore()
			tickets := newTicketStore()
			options := sceneOptions{noKeySource: true, client: referenceTokens, tickets: tickets, configure: func(root *di.Root) {
				root.ServerConfig().SetAuthorizationCodeStore(codes)
				root.ServerConfig().SetHandleStorage(storage.HandleStorageHashed)
			}}
			inBubble(t, options, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				other := newLoginScene(t, options)
				other.browser.Jar = s.browser.Jar
				s.authenticate("alice")
				time.Sleep(2 * time.Minute)

				entered := s.startAtLogin(apiOnly(requirement.extra))
				other.requireLoginRequired(other.open(entered.returnUrl))
				state, _ := other.lastRefusal()
				a.Equal("not verified", state)
				time.Sleep(time.Second)
				s.authenticate("alice")
				answered := other.open(entered.returnUrl)
				if requirement.extra.Get(maxAgeParameter) == "60" {
					// The login is recent, whoever sent the user there.
					other.requireCode(answered)
				} else {
					other.requireLoginRequired(answered)
				}
				a.Zero(other.logins)

				time.Sleep(2 * time.Minute)
				entered = s.startAtLogin(apiOnly(requirement.extra))
				time.Sleep(time.Second)
				other.authenticate("alice")
				s.requireCode(s.open(entered.returnUrl))
			})
		})
	}
}

// brokenRecordStore is a store of managed keys that cannot be read.
type brokenRecordStore struct{ keymgmt.RecordStore }

func (brokenRecordStore) List(context.Context) ([]*keymgmt.Record, error) {
	return nil, errors.New("records unavailable")
}

func (brokenRecordStore) Create(context.Context, *keymgmt.Record) error {
	return errors.New("records unavailable")
}

func TestManagedKeysUnavailable(t *testing.T) {
	t.Parallel()
	for _, form := range []requestForm{formPlain, formPushed} {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form, noKeySource: true, client: referenceTokens, configure: func(root *di.Root) {
				options := godi.GetRequired[*config_options.WicketOptions](root)
				options.KeyManagement.Enabled = true
				options.KeyManagement.AllowUnencryptedKeys = true
				root.ServerConfig().SetRecordStore(brokenRecordStore{})
			}}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				target := s.address(apiOnly(loginParameters(promptParameter, "login")))
				for range 2 {
					// The second time shows that the first consumed nothing.
					answered := s.open(target)
					require.Equal(t, http.StatusInternalServerError, answered.status, "%+v", answered)
				}
				require.Empty(t, s.logs.find(slog.LevelWarn, "receipt"))
				// A request that needs no receipt is served.
				s.requireCode(s.start(apiOnly(nil)))
			})
		})
	}
}

// TestConfiguredStoreWithoutCredential: a store that has no credential is a
// fault to be seen, not a server without signing credentials.
func TestConfiguredStoreWithoutCredential(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{keys: &sceneKeys{}, client: referenceTokens}, func(t *testing.T, s *loginScene) {
		require.Empty(t, s.logs.find(slog.LevelWarn, "receipt"))
		require.Equal(t, http.StatusInternalServerError, s.start(apiOnly(loginParameters(promptParameter, "login"))).status)
		require.Zero(t, s.logins)
	})
}
