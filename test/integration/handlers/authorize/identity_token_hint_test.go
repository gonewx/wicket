// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"crypto/ecdsa"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/storage"
)

// mint signs an identity token of the scene with changes on top; it expired
// an hour ago.
func (s *loginScene) mint(sub string, kind string, changes map[string]any) string {
	s.t.Helper()
	now := time.Now()
	payload := map[string]any{
		"iss": sceneBase, "aud": sceneClient, "sub": sub,
		"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix(),
	}
	maps.Copy(payload, changes)
	for name, value := range payload {
		if value == nil {
			delete(payload, name)
		}
	}
	credential, err := s.keys.GetSigningCredentials(s.t.Context())
	require.NoError(s.t, err)
	return compact(s.t, credential.Key.(*ecdsa.PrivateKey), credential.Kid, kind, payload)
}

func (s *loginScene) identityToken(sub string) string {
	s.t.Helper()
	return s.mint(sub, "JWT", nil)
}

func hinted(hint string, prompt string) url.Values {
	values := loginParameters(hintParameter, hint)
	if prompt != "" {
		values.Set(promptParameter, prompt)
	}
	return values
}

func TestIdentityTokenHintOfAnotherUser(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		for _, prompt := range []string{"none", "", "consent", "login", "select_account", "create"} {
			t.Run(string(form)+"/"+prompt, func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
					a := require.New(t)
					hint := s.identityToken("alice")
					s.authenticate("bob")
					time.Sleep(2 * time.Minute)
					if prompt == "none" {
						s.requireLoginRequired(s.start(hinted(hint, prompt)))
						a.Zero(s.logins)
						return
					}
					page := "login"
					if prompt == "create" {
						page = "register"
					}

					// Still the other user.
					entered := s.start(hinted(hint, prompt))
					s.requirePage(entered, page)
					a.NotEmpty(s.receiptOf(entered.returnUrl))
					time.Sleep(time.Second)
					s.authenticate("bob")
					s.requireLoginRequired(s.open(entered.returnUrl))
					_, reason := s.lastRefusal()
					a.Equal("other user than id_token_hint", reason)

					// The user of the hint.
					entered = s.start(hinted(hint, prompt))
					s.requirePage(entered, page)
					time.Sleep(time.Second)
					s.authenticate("alice")
					answered := s.open(entered.returnUrl)
					if prompt == "consent" {
						s.requirePage(answered, "consent")
						s.consent(answered.returnUrl, "allow")
						answered = s.open(answered.returnUrl)
					}
					s.requireCode(answered)
					a.Equal("alice", s.redeem(answered.code)["sub"])
				})
			})
		}
	}
}

func TestIdentityTokenHintOfTheUser(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				hint := s.identityToken("alice")
				s.requireCode(s.start(hinted(hint, "")))
				s.requireCode(s.start(hinted(hint, "none")))
				// One the server issued itself.
				issued := s.start(nil)
				s.requireCode(issued)
				require.Zero(t, s.logins)
				// login still asks for a login.
				time.Sleep(2 * time.Minute)
				s.requireLoginRequired(s.open(s.startAtLogin(hinted(hint, "login")).returnUrl))
				// Nobody is logged in.
				s.signOut()
				s.requireLoginRequired(s.start(hinted(hint, "none")))
				entered := s.startAtLogin(hinted(hint, ""))
				s.authenticate("alice")
				s.requireCode(s.open(entered.returnUrl))
			})
		})
	}
}

func TestIdentityTokenHintIsNotValid(t *testing.T) {
	t.Parallel()
	hints := map[string]func(s *loginScene) string{
		"another audience": func(s *loginScene) string { return s.mint("alice", "JWT", map[string]any{"aud": sceneOtherClient}) },
		"another issuer": func(s *loginScene) string {
			return s.mint("alice", "JWT", map[string]any{"iss": "https://other.example"})
		},
		"no subject":      func(s *loginScene) string { return s.mint("", "JWT", map[string]any{"sub": nil}) },
		"empty subject":   func(s *loginScene) string { return s.mint("", "JWT", nil) },
		"numeric subject": func(s *loginScene) string { return s.mint("", "JWT", map[string]any{"sub": 7}) },
		"garbage":         func(*loginScene) string { return "garbage" },
		"too long": func(s *loginScene) string {
			return s.mint("alice", "JWT", map[string]any{"pad": strings.Repeat("x", 4000)})
		},
		"an access token":   func(s *loginScene) string { return s.mint("alice", "at+jwt", nil) },
		"a client_id claim": func(s *loginScene) string { return s.mint("alice", "JWT", map[string]any{"client_id": sceneClient}) },
		"signature of a stranger": func(s *loginScene) string {
			return compact(s.t, newEcKey(s.t), "first", "JWT", map[string]any{"iss": sceneBase, "aud": sceneClient, "sub": "alice"})
		},
		"retired key": func(s *loginScene) string {
			hint := s.identityToken("alice")
			s.keys.rotate(s.t, "second")
			s.keys.set(func() { s.keys.published = s.keys.published[1:] })
			return hint
		},
	}
	for name, make := range hints {
		for _, form := range requestForms {
			t.Run(name+"/"+string(form), func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
					a := require.New(t)
					s.authenticate("alice")
					hint := make(s)
					for _, prompt := range []string{"", "none", "login", "select_account", "create", "consent"} {
						s.logs.reset()
						refused := s.start(hinted(hint, prompt))
						s.requireLoginRequired(refused)
						a.Equal("id_token_hint is not valid", refused.description)
						// Anybody can send a hint that is not valid. One this
						// server signed without a subject is its own fault.
						level, other := slog.LevelInfo, slog.LevelWarn
						if name == "no subject" || name == "empty subject" {
							level, other = other, level
						}
						logged := s.logs.find(level, "id_token_hint")
						a.Len(logged, 1)
						a.Empty(s.logs.find(other, "id_token_hint"))
						a.NotContains(logged[0].String(), "alice")
						a.NotContains(logged[0].String(), hint)
					}
					a.Zero(s.logins)
				})
			})
		}
	}
}

func TestIdentityTokenHintOfAFormerKey(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		hint := s.identityToken("alice")
		s.keys.rotate(t, "second")
		s.requireCode(s.start(hinted(hint, "none")))
	})
}

func TestIdentityTokenHintIsNotReadWhenPushed(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{form: formPushed}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		// address requires the push to succeed.
		target := s.address(hinted("garbage", ""))
		s.requireLoginRequired(s.open(target))
	})
}

func TestIdentityTokenHintOnFailure(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				target := s.address(hinted(s.identityToken("alice"), ""))
				s.keys.set(func() { s.keys.publishErr = errors.New("keys unavailable") })
				failingRead := s.keys.published
				s.keys.set(func() { s.keys.published = nil })
				require.Equal(t, http.StatusInternalServerError, s.open(target).status)
				s.keys.set(func() { s.keys.publishErr, s.keys.published = nil, failingRead })
				s.requireCode(s.open(target))
			})
		})
	}
}

// TestIdentityTokenHintWithoutAnyKeySource: a server that has never had a key
// to verify with issued no identity token, so no hint is valid. The client
// learns that it has to leave the hint out.
func TestIdentityTokenHintWithoutAnyKeySource(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form, noKeySource: true, client: referenceTokens}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				s.authenticate("alice")
				for _, hint := range []string{s.identityToken("alice"), "garbage"} {
					for _, prompt := range []string{"", "none", "login"} {
						s.logs.reset()
						refused := s.start(apiOnly(hinted(hint, prompt)))
						s.requireLoginRequired(refused)
						a.Equal("id_token_hint is not valid", refused.description)
						a.Len(s.logs.find(slog.LevelWarn, "id_token_hint"), 1)
						a.Empty(s.logs.find(slog.LevelError, ""))
					}
				}
				a.Zero(s.logins)
				s.requireCode(s.start(apiOnly(nil)))
			})
		})
	}
}

// TestIdentityTokenHintWhileAConfiguredSourceIsEmpty: a source without keys is
// a fault that can be mended, and a pushed request outlasts it.
func TestIdentityTokenHintWhileAConfiguredSourceIsEmpty(t *testing.T) {
	t.Parallel()
	for name, source := range map[string]struct {
		withoutSigning bool
		withCredential bool
	}{
		"credential without a published key": {withCredential: true},
		"neither credential nor key":         {},
		"only a validation keys store":       {withoutSigning: true},
	} {
		for _, form := range requestForms {
			t.Run(name+"/"+string(form), func(t *testing.T) {
				t.Parallel()
				keys := newSceneKeys(t)
				options := sceneOptions{form: form, keys: keys, client: referenceTokens}
				if source.withoutSigning {
					options.noKeySource = true
					options.configure = func(root *di.Root) {
						root.ServerConfig().SetValidationKeysStores([]storage.ValidationKeysStore{keys})
					}
				}
				inBubble(t, options, func(t *testing.T, s *loginScene) {
					s.authenticate("alice")
					target := s.address(apiOnly(hinted(s.identityToken("alice"), "")))
					credential, published := keys.credential, keys.published
					keys.set(func() {
						keys.published = nil
						if !source.withCredential {
							keys.credential = nil
						}
					})
					require.Equal(t, http.StatusInternalServerError, s.open(target).status)
					keys.set(func() { keys.credential, keys.published = credential, published })
					s.requireCode(s.open(target))
				})
			})
		}
	}
}
