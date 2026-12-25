// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"crypto/ecdsa"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/internal/loginreceipt"
	"github.com/gonewx/wicket/pushedauth"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// loginRequirement is a request that asks for a login the session of the
// scene does not offer.
type loginRequirement struct {
	name  string
	extra url.Values
}

var loginRequirements = []loginRequirement{
	{"login", loginParameters(promptParameter, "login")},
	{"login select_account", loginParameters(promptParameter, "login select_account")},
	{"max_age=0", loginParameters(maxAgeParameter, "0")},
	{"max_age=60", loginParameters(maxAgeParameter, "60")},
}

// forEachRequirement runs body for every form and login requirement, with
// alice logged in for two minutes.
func forEachRequirement(t *testing.T, body func(s *loginScene, extra url.Values)) {
	t.Helper()
	t.Parallel()
	for _, form := range requestForms {
		for _, requirement := range loginRequirements {
			t.Run(string(form)+"/"+requirement.name, func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
					s.authenticate("alice")
					time.Sleep(2 * time.Minute)
					body(s, requirement.extra)
				})
			})
		}
	}
}

func TestRequiredLoginMustTakePlace(t *testing.T) {
	forEachRequirement(t, func(s *loginScene, extra url.Values) {
		a := require.New(s.t)

		// The user returns without a login.
		entered := s.startAtLogin(extra)
		a.NotEmpty(s.receiptOf(entered.returnUrl))
		s.requireLoginRequired(s.open(entered.returnUrl))
		a.Equal(1, s.logins)

		// The user logs in.
		entered = s.startAtLogin(extra)
		time.Sleep(5 * time.Second)
		s.authenticate("alice")
		loggedInAt := time.Now().Unix()
		answered := s.open(entered.returnUrl)
		s.requireCode(answered)
		a.EqualValues(loggedInAt, s.redeem(answered.code)["auth_time"])
		a.Equal(2, s.logins)

		// The same address again, by the same browser, when the session is
		// older than a max_age of a minute.
		time.Sleep(90 * time.Second)
		replayed := s.open(entered.returnUrl)
		if s.form == formPushed {
			s.requireError(replayed, wicket.AuthorizeErrorsInvalidRequestUri)
		} else {
			s.requireCode(replayed)
		}

		// The receipt expires: one more login, with a receipt of its own.
		entered = s.startAtLogin(extra)
		time.Sleep(31 * time.Minute)
		s.authenticate("alice")
		if extra.Get(maxAgeParameter) == "60" {
			// This login satisfies the request without a receipt.
			s.requireCode(s.open(entered.returnUrl))
			return
		}
		again := s.open(entered.returnUrl)
		s.requirePage(again, "login")
		a.NotEqual(s.receiptOf(entered.returnUrl), s.receiptOf(again.returnUrl))
		time.Sleep(5 * time.Second)
		s.authenticate("alice")
		s.requireCode(s.open(again.returnUrl))
	})
}

func TestExpiredReceiptWithoutLogin(t *testing.T) {
	forEachRequirement(t, func(s *loginScene, extra url.Values) {
		entered := s.startAtLogin(extra)
		time.Sleep(30 * time.Minute)
		again := s.open(entered.returnUrl)
		s.requirePage(again, "login")
		s.requireLoginRequired(s.open(again.returnUrl))
	})
}

// TestReturnWithoutSession: whoever returns with a valid receipt but without
// a session has not refused anything yet.
func TestReturnWithoutSession(t *testing.T) {
	forEachRequirement(t, func(s *loginScene, extra url.Values) {
		s.signOut()
		entered := s.startAtLogin(extra)
		again := s.open(entered.returnUrl)
		s.requirePage(again, "login")
		require.NotEmpty(s.t, s.receiptOf(again.returnUrl))
		s.authenticate("alice")
		s.requireCode(s.open(again.returnUrl))
	})
}

// TestLoginInAnotherTab: a login since the request counts, whatever it was
// made for.
func TestLoginInAnotherTab(t *testing.T) {
	forEachRequirement(t, func(s *loginScene, extra url.Values) {
		first := s.startAtLogin(extra)
		second := s.startAtLogin(extra)
		time.Sleep(time.Second)
		s.authenticate("alice")
		s.requireCode(s.open(second.returnUrl))
		s.requireCode(s.open(first.returnUrl))
	})
}

func TestAccountSelectionKeepsTheSession(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				s.authenticate("alice")
				authenticated := time.Now().Unix()
				time.Sleep(2 * time.Minute)
				selection := loginParameters(promptParameter, "select_account")

				entered := s.startAtLogin(selection)
				answered := s.open(entered.returnUrl)
				s.requireCode(answered)
				a.EqualValues(authenticated, s.redeem(answered.code)["auth_time"])

				// An age limit is judged on its own.
				limited := url.Values{promptParameter: {"select_account"}, maxAgeParameter: {"60"}}
				s.requireLoginRequired(s.open(s.startAtLogin(limited).returnUrl))
				limited.Set(maxAgeParameter, "600")
				s.requireCode(s.open(s.startAtLogin(limited).returnUrl))

				// Together with login the stricter rule applies.
				both := loginParameters(promptParameter, "select_account login")
				s.requireLoginRequired(s.open(s.startAtLogin(both).returnUrl))

				entered = s.startAtLogin(selection)
				refused := s.open(s.withoutReceipt(entered.returnUrl))
				s.requireError(refused, wicket.AuthorizeErrorsAccountSelectionRequired)

				entered = s.startAtLogin(selection)
				time.Sleep(31 * time.Minute)
				again := s.open(entered.returnUrl)
				s.requirePage(again, "login")
				s.requireCode(s.open(again.returnUrl))
			})
		})
	}
}

func TestReceiptOfAnotherBrowser(t *testing.T) {
	t.Parallel()
	for _, initiator := range []string{"", "bob", "alice"} {
		for _, age := range []time.Duration{5 * time.Second, 50 * time.Second, 59 * time.Second, 60 * time.Second, 70 * time.Second, time.Hour} {
			t.Run(fmt.Sprintf("initiator %q, session of %s", initiator, age), func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
					if initiator != "" {
						s.authenticate(initiator)
					}
					time.Sleep(time.Hour)
					starting := s.newBrowser()
					s.authenticate("alice")
					returning := s.browser
					time.Sleep(age)

					s.browser = starting
					entered := s.startAtLogin(loginParameters(promptParameter, "login"))
					s.browser = returning
					answered := s.open(entered.returnUrl)

					switch {
					case age > time.Minute:
						s.requireLoginRequired(answered)
					case initiator == "alice":
						// A later authentication of the user who started.
						s.requireCode(answered)
					default:
						// Not certain: the login page decides.
						s.requirePage(answered, "login")
						s.requireLoginRequired(s.open(answered.returnUrl))
						time.Sleep(time.Second)
						s.authenticate("alice")
						s.requireCode(s.open(answered.returnUrl))
					}
				})
			})
		}
	}
}

func TestLoginPageThatDropsTheReceipt(t *testing.T) {
	forEachRequirement(t, func(s *loginScene, extra url.Values) {
		a := require.New(s.t)
		for _, damage := range []struct {
			state  string
			change func(url.Values)
		}{
			{"missing", func(values url.Values) { values.Del(loginreceipt.Parameter) }},
			{"repeated", func(values url.Values) { values.Add(loginreceipt.Parameter, values.Get(loginreceipt.Parameter)) }},
			{"not verified", func(values url.Values) { values.Set(loginreceipt.Parameter, "changed") }},
			{"issued for other parameters", func(values url.Values) { values.Set("added", "by the page") }},
		} {
			for _, login := range []bool{false, true} {
				time.Sleep(2 * time.Minute)
				s.logins = 0
				s.logs.reset()
				entered := s.startAtLogin(extra)
				time.Sleep(time.Second)
				if login {
					s.authenticate("alice")
				}
				answered := s.open(s.changed(entered.returnUrl, damage.change))
				a.Equal(1, s.logins, "%s, login %v", damage.state, login)
				if login && extra.Get(maxAgeParameter) == "60" {
					s.requireCode(answered)
					a.Empty(s.refusals())
					continue
				}
				s.requireLoginRequired(answered)
				a.Len(s.refusals(), 1)
				state, _ := s.lastRefusal()
				a.Equal(damage.state, state)
			}
		}
	})
}

func TestClientSuppliedReturnParameters(t *testing.T) {
	t.Parallel()
	login := loginParameters(promptParameter, "login")

	for _, form := range []requestForm{formPlain, formStored, formPushed} {
		t.Run("at the entry, "+string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				receipt := s.receiptOf(s.startAtLogin(login).returnUrl)
				time.Sleep(time.Second)
				entered := s.startAtLogin(url.Values{
					promptParameter:         {"login"},
					wicket.SuppressedPrompt: {"login"},
					loginreceipt.Parameter:  {receipt},
				})
				require.NotEqual(t, receipt, s.receiptOf(entered.returnUrl))
				s.requireLoginRequired(s.open(entered.returnUrl))
			})
		})
	}

	t.Run("next to the reference to a pushed request", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{form: formPushed}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			s.requirePage(s.open(s.address(login)+"&suppressed_prompt=login"), "login")
		})
	})

	t.Run("at the callback", func(t *testing.T) {
		t.Parallel()
		for _, stored := range []bool{false, true} {
			form := formPlain
			if stored {
				form = formStored
			}
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				values := sceneParameters(login)
				values.Set(wicket.SuppressedPrompt, "login")
				s.requireLoginRequired(s.open("/" + wicket.ProtocolRoutePathsAuthorizeCallback + "?" + values.Encode()))
				state, _ := s.lastRefusal()
				require.Equal(t, "missing", state)
			})
		}
	})

	for _, name := range []string{wicket.SuppressedPrompt, loginreceipt.Parameter} {
		for _, form := range []requestForm{formValue, formReference} {
			t.Run(name+" in a "+string(form), func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
					s.authenticate("alice")
					refused := s.start(url.Values{promptParameter: {"login"}, name: {"login"}})
					s.requirePage(refused, "error")
					s.requireError(refused, wicket.AuthorizeErrorsInvalidRequestObject)
				})
			})
		}
		t.Run(name+" in a pushed request object", func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
				values := url.Values{
					wicket.AuthorizeRequestClientId: {sceneClient},
					wicket.AuthorizeRequestRequest:  {s.requestObject(sceneParameters(url.Values{promptParameter: {"login"}, name: {"login"}}))},
				}
				status, answer := s.push(values)
				require.Equal(t, http.StatusBadRequest, status)
				require.Equal(t, wicket.AuthorizeErrorsInvalidRequestObject.Error(), answer["error"])
			})
		})
	}

	t.Run("another receipt", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
			a := require.New(t)
			s.authenticate("alice")
			time.Sleep(2 * time.Minute)
			entered := s.startAtLogin(login)
			other := s.startAtLogin(url.Values{promptParameter: {"login"}, wicket.AuthorizeRequestState: {"other"}})
			otherClient := s.startAtLogin(url.Values{promptParameter: {"login"}, wicket.AuthorizeRequestClientId: {sceneOtherClient}})
			time.Sleep(time.Second)
			s.authenticate("alice")
			identityToken := compact(t, s.keys.credential.Key.(*ecdsa.PrivateKey), "first", "JWT", map[string]any{"iss": sceneBase, "sub": "alice", "aud": sceneClient, "iat": time.Now().Unix()})

			for _, tc := range []struct {
				state  string
				change func(url.Values)
			}{
				{"repeated", func(values url.Values) { values.Add(loginreceipt.Parameter, s.receiptOf(other.returnUrl)) }},
				{"issued for other parameters", func(values url.Values) { values.Set(loginreceipt.Parameter, s.receiptOf(other.returnUrl)) }},
				{"issued for other parameters", func(values url.Values) {
					values.Set(loginreceipt.Parameter, s.receiptOf(otherClient.returnUrl))
				}},
				{"issued for other parameters", func(values url.Values) { values.Set(wicket.AuthorizeRequestState, "other") }},
				{"issued for other parameters", func(values url.Values) { values.Set(wicket.AuthorizeRequestClientId, sceneOtherClient) }},
				{"issued for other parameters", func(values url.Values) { values.Set(wicket.SuppressedPrompt, "login consent") }},
				{"not verified", func(values url.Values) { values.Set(loginreceipt.Parameter, identityToken) }},
			} {
				s.requireLoginRequired(s.open(s.changed(entered.returnUrl, tc.change)))
				state, _ := s.lastRefusal()
				a.Equal(tc.state, state)
			}
			// Untouched it is still good.
			s.requireCode(s.open(entered.returnUrl))
		})
	})
}

func requireConsent(client *storage_models.Client) { client.RequireConsent = true }

func TestConsentPageKeepsTheReceipt(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form, client: requireConsent}, func(t *testing.T, s *loginScene) {
				s.authenticate("alice")
				time.Sleep(2 * time.Minute)
				for _, requirement := range loginRequirements {
					entered := s.startAtLogin(requirement.extra)
					time.Sleep(time.Second)
					s.authenticate("alice")
					asked := s.open(entered.returnUrl)
					s.requirePage(asked, "consent")
					require.Equal(t, s.receiptOf(entered.returnUrl), s.receiptOf(asked.returnUrl), requirement.name)
					// Time spent on the consent page does not ask for another
					// login.
					time.Sleep(2 * time.Minute)
					s.consent(asked.returnUrl, "allow")
					s.requireCode(s.open(asked.returnUrl))
				}
			})
		})
	}
}

func TestMaximumAgeExtremes(t *testing.T) {
	t.Parallel()
	t.Run("accepted", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(time.Hour)
			for _, seconds := range []int64{3600, 9223372036, 9223372037, 9300000000, math.MaxInt64} {
				s.requireCode(s.start(loginParameters(maxAgeParameter, strconv.FormatInt(seconds, 10))))
			}
			require.Zero(t, s.logins)
			s.startAtLogin(loginParameters(maxAgeParameter, "3599"))
		})
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			for _, value := range []string{"-1", "9223372036854775808"} {
				s.requireError(s.start(loginParameters(maxAgeParameter, value)), wicket.AuthorizeErrorsInvalidRequest)
			}
		})
	})
	t.Run("without a user interface", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(2 * time.Minute)
			for _, seconds := range []string{"0", "60"} {
				s.requireLoginRequired(s.start(url.Values{promptParameter: {"none"}, maxAgeParameter: {seconds}}))
			}
			s.requireCode(s.start(url.Values{promptParameter: {"none"}, maxAgeParameter: {"600"}}))
			require.Zero(t, s.logins)
		})
	})
}

func TestSessionLifetimeOfClient(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form, client: func(c *storage_models.Client) { c.UserSsoLifetime = 60 }}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				s.authenticate("alice")
				s.requireCode(s.start(nil))
				time.Sleep(2 * time.Minute)

				s.requireLoginRequired(s.open(s.startAtLogin(nil).returnUrl))
				state, _ := s.lastRefusal()
				a.Equal("valid", state)

				entered := s.startAtLogin(nil)
				s.requireLoginRequired(s.open(s.withoutReceipt(entered.returnUrl)))

				entered = s.startAtLogin(nil)
				time.Sleep(time.Second)
				s.authenticate("alice")
				time.Sleep(2 * time.Minute)
				s.requireCode(s.open(entered.returnUrl))
				a.Equal(3, s.logins)
			})
		})
	}
	t.Run("longer than any session", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{client: func(c *storage_models.Client) { c.UserSsoLifetime = math.MaxInt }}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(time.Hour)
			s.requireCode(s.start(nil))
		})
	})
}

func TestSessionAgesOnTheConsentPage(t *testing.T) {
	t.Parallel()
	limits := map[string]struct {
		extra  url.Values
		client func(*storage_models.Client)
	}{
		"max_age": {extra: loginParameters(maxAgeParameter, "60"), client: requireConsent},
		"session lifetime of the client": {client: func(c *storage_models.Client) {
			requireConsent(c)
			c.UserSsoLifetime = 60
		}},
	}
	for name, limit := range limits {
		for _, form := range requestForms {
			t.Run(name+"/"+string(form), func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form, client: limit.client}, func(t *testing.T, s *loginScene) {
					a := require.New(t)
					s.authenticate("alice")
					asked := s.start(limit.extra)
					s.requirePage(asked, "consent")
					a.Empty(s.receiptOf(asked.returnUrl))
					time.Sleep(2 * time.Minute)
					s.consent(asked.returnUrl, "allow")

					again := s.open(asked.returnUrl)
					s.requirePage(again, "login")
					a.NotEmpty(s.receiptOf(again.returnUrl))
					time.Sleep(time.Second)
					s.authenticate("alice")
					asked = s.open(again.returnUrl)
					s.requirePage(asked, "consent")
					s.consent(asked.returnUrl, "allow")
					s.requireCode(s.open(asked.returnUrl))
					a.Equal(1, s.logins)

					// The same address without an answer to the consent page.
					asked = s.start(limit.extra)
					s.requirePage(asked, "consent")
					time.Sleep(2 * time.Minute)
					s.requireLoginRequired(s.open(asked.returnUrl))
					a.Equal(1, s.logins)
				})
			})
		}
	}

	// The age is excused when the request went to the consent page without a
	// receipt, not when it returns with one that is no good.
	spoiled := map[string]func(s *loginScene) []string{
		"not verified": func(*loginScene) []string { return []string{"garbage"} },
		"repeated": func(s *loginScene) []string {
			receipt := s.receiptOf(s.startAtLogin(loginParameters(promptParameter, "login")).returnUrl)
			return []string{receipt, receipt}
		},
		"issued for other parameters": func(s *loginScene) []string {
			return []string{s.receiptOf(s.startAtLogin(loginParameters(promptParameter, "login")).returnUrl)}
		},
	}
	for want, receipts := range spoiled {
		for _, form := range requestForms {
			t.Run("receipt "+want+"/"+string(form), func(t *testing.T) {
				t.Parallel()
				inBubble(t, sceneOptions{form: form, client: requireConsent}, func(t *testing.T, s *loginScene) {
					a := require.New(t)
					s.authenticate("alice")
					asked := s.start(loginParameters(maxAgeParameter, "60"))
					s.requirePage(asked, "consent")
					added := receipts(s)
					returnUrl := s.changed(asked.returnUrl, func(values url.Values) { values[loginreceipt.Parameter] = added })
					logins := s.logins
					time.Sleep(2 * time.Minute)
					s.consent(returnUrl, "allow")
					s.requireLoginRequired(s.open(returnUrl))
					state, reason := s.lastRefusal()
					a.Equal(want, state)
					a.Equal("session too old", reason)
					a.Equal(logins, s.logins)
				})
			})
		}
	}

	// The answer to the consent page excuses nothing but the age.
	t.Run("another requirement as well", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{client: requireConsent}, func(t *testing.T, s *loginScene) {
			hint := s.identityToken("alice")
			for name, extra := range map[string]url.Values{
				"login":     {promptParameter: {"login"}, maxAgeParameter: {"60"}},
				"max_age=0": {maxAgeParameter: {"0"}},
				"hint":      {hintParameter: {hint}, maxAgeParameter: {"60"}},
			} {
				s.authenticate("bob")
				time.Sleep(2 * time.Minute)
				entered := s.startAtLogin(extra)
				returnUrl := s.withoutReceipt(entered.returnUrl)
				s.consent(returnUrl, "allow")
				s.requireLoginRequired(s.open(returnUrl))
				state, _ := s.lastRefusal()
				require.Equal(t, "missing", state, name)
			}
		})
	})
	t.Run("unknown identity provider as well", func(t *testing.T) {
		t.Parallel()
		inBubble(t, sceneOptions{client: func(c *storage_models.Client) {
			requireConsent(c)
			c.EnableLocalLogin = false
		}}, func(t *testing.T, s *loginScene) {
			s.plant(ticketOf("alice", time.Now().Unix(), ""))
			time.Sleep(2 * time.Minute)
			returnUrl := s.withoutReceipt(s.startAtLogin(loginParameters(maxAgeParameter, "60")).returnUrl)
			s.consent(returnUrl, "allow")
			s.requireLoginRequired(s.open(returnUrl))
			_, reason := s.lastRefusal()
			require.Equal(t, "no idp", reason)
		})
	})
}

func TestRefusalLogNamesTheReason(t *testing.T) {
	t.Parallel()
	login := loginParameters(promptParameter, "login")
	restricted := func(c *storage_models.Client) { c.IdentityProviderRestrictions = []string{"external"} }
	for _, tc := range []struct {
		reason string
		state  string
		client func(*storage_models.Client)
		run    func(s *loginScene) step
	}{
		{reason: "auth_time unknown", state: "valid", run: func(s *loginScene) step {
			entered := s.startAtLogin(login)
			s.plant(ticketOf("secret-user", nil, "local"))
			return s.open(entered.returnUrl)
		}},
		{reason: "auth_time not newer than the previous session", state: "valid", run: func(s *loginScene) step {
			return s.open(s.startAtLogin(login).returnUrl)
		}},
		{reason: "auth_time before the request", state: "valid", run: func(s *loginScene) step {
			s.signOut()
			entered := s.startAtLogin(login)
			s.plant(ticketOf("secret-user", time.Now().Add(-61*time.Second).Unix(), "local"))
			return s.open(entered.returnUrl)
		}},
		{reason: "no sub", state: "missing", run: func(s *loginScene) step {
			s.plant(ticketOf("", time.Now().Unix(), "local"))
			return s.open(s.startAtLogin(nil).returnUrl)
		}},
		{reason: "no idp", state: "missing", client: restricted, run: func(s *loginScene) step {
			s.plant(ticketOf("secret-user", time.Now().Unix(), ""))
			return s.open(s.startAtLogin(nil).returnUrl)
		}},
		{reason: "other user than id_token_hint", state: "valid", run: func(s *loginScene) step {
			return s.open(s.startAtLogin(loginParameters(hintParameter, s.identityToken("hinted-user"))).returnUrl)
		}},
		{reason: "session too old", state: "missing", run: func(s *loginScene) step {
			return s.open(s.withoutReceipt(s.startAtLogin(loginParameters(maxAgeParameter, "60")).returnUrl))
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{client: tc.client}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				s.authenticate("secret-user")
				time.Sleep(2 * time.Minute)
				s.requireLoginRequired(tc.run(s))
				a.Len(s.refusals(), 1)
				state, reason := s.lastRefusal()
				a.Equal(tc.reason, reason)
				a.Equal(tc.state, state)
				text := s.refusals()[0].String()
				a.Contains(text, sceneClient)
				a.NotContains(text, "secret-user")
				a.NotContains(text, "hinted-user")
				a.NotContains(text, "eyJ")
			})
		})
	}
}

func TestLoginClockTolerance(t *testing.T) {
	t.Parallel()
	login := loginParameters(promptParameter, "login")
	// loginPageAt signs sub in with a clock that is off by shift.
	loginPageAt := func(s *loginScene, sub string, shift time.Duration) {
		s.t.Helper()
		require.NoError(s.t, s.signIn(ticketOf(sub, time.Now().Add(shift).Unix(), "local")))
	}
	for name, run := range map[string]func(t *testing.T, s *loginScene){
		"login within the second of the request": func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(2 * time.Minute)
			entered := s.startAtLogin(login)
			time.Sleep(200 * time.Millisecond)
			s.authenticate("alice")
			s.requireCode(s.open(entered.returnUrl))
		},
		"session, request and login within one second": func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			entered := s.startAtLogin(login)
			s.authenticate("alice")
			s.requireLoginRequired(s.open(entered.returnUrl))
		},
		"slow clock, same user": func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(2 * time.Minute)
			entered := s.startAtLogin(login)
			loginPageAt(s, "alice", -60*time.Second)
			s.requireCode(s.open(entered.returnUrl))
		},
		"slow clock, another user": func(t *testing.T, s *loginScene) {
			s.authenticate("bob")
			time.Sleep(2 * time.Minute)
			entered := s.startAtLogin(login)
			loginPageAt(s, "alice", -60*time.Second)
			again := s.open(entered.returnUrl)
			s.requirePage(again, "login")
			time.Sleep(time.Second)
			loginPageAt(s, "alice", -60*time.Second)
			s.requireCode(s.open(again.returnUrl))
		},
		"slow clock, no session": func(t *testing.T, s *loginScene) {
			entered := s.startAtLogin(login)
			loginPageAt(s, "alice", -60*time.Second)
			again := s.open(entered.returnUrl)
			s.requirePage(again, "login")
			time.Sleep(time.Second)
			loginPageAt(s, "alice", -60*time.Second)
			s.requireCode(s.open(again.returnUrl))
		},
		"slow clock, login that takes longer": func(t *testing.T, s *loginScene) {
			entered := s.startAtLogin(login)
			time.Sleep(time.Minute)
			loginPageAt(s, "alice", -60*time.Second)
			s.requireCode(s.open(entered.returnUrl))
		},
		"clock slow by a second, page that returns at once": func(t *testing.T, s *loginScene) {
			entered := s.startAtLogin(login)
			loginPageAt(s, "alice", -time.Second)
			again := s.open(entered.returnUrl)
			s.requirePage(again, "login")
			s.requireLoginRequired(s.open(again.returnUrl))
		},
		"clock slower than tolerated": func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(2 * time.Minute)
			entered := s.startAtLogin(login)
			loginPageAt(s, "alice", -61*time.Second)
			s.requireLoginRequired(s.open(entered.returnUrl))
			_, reason := s.lastRefusal()
			require.Equal(s.t, "auth_time before the request", reason)
		},
		"fast clock": func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			time.Sleep(2 * time.Minute)
			entered := s.startAtLogin(login)
			loginPageAt(s, "alice", time.Hour)
			s.requireCode(s.open(entered.returnUrl))
		},
		"fast clock of the login before": func(t *testing.T, s *loginScene) {
			loginPageAt(s, "alice", time.Minute)
			entered := s.startAtLogin(login)
			s.authenticate("alice")
			s.requireLoginRequired(s.open(entered.returnUrl))
			entered = s.startAtLogin(login)
			time.Sleep(61 * time.Second)
			s.authenticate("alice")
			s.requireCode(s.open(entered.returnUrl))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{}, run)
		})
	}
}

func acrTicket(sub string, authTime int64, acr string) *claims.ClaimsPrincipal {
	return ticketOf(sub, authTime, wicket.LocalIdentityProvider, &claims.Claim{Type: wicket.JwtClaimTypesAuthenticationContextClassReference, Value: acr})
}

func enforceAcr(root *di.Root) { root.ServerConfig().RequireRequestedAcr() }

func TestRequestedAcrIgnoresClientMarker(t *testing.T) {
	t.Parallel()
	strong := loginParameters(wicket.AuthorizeRequestAcrValues, "urn:strong")
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form, configure: enforceAcr}, func(t *testing.T, s *loginScene) {
				a := require.New(t)
				authenticated := time.Now().Unix()
				a.NoError(s.signIn(acrTicket("alice", authenticated, "urn:weak")))
				time.Sleep(2 * time.Minute)

				// The marker of the client does not count as a visit.
				if form == formPlain || form == formStored || form == formPushed {
					marked := url.Values{wicket.AuthorizeRequestAcrValues: {"urn:strong"}, wicket.SuppressedPrompt: {"login"}}
					s.requirePage(s.start(marked), "login")
				}

				// A step-up that keeps the time of the authentication.
				entered := s.startAtLogin(strong)
				a.NoError(s.signIn(acrTicket("alice", authenticated, "urn:strong")))
				answered := s.open(entered.returnUrl)
				s.requireCode(answered)
				token := s.redeem(answered.code)
				a.EqualValues(authenticated, token["auth_time"])
				a.Equal("urn:strong", token["acr"])

				// Not satisfied after the visit.
				a.NoError(s.signIn(acrTicket("alice", authenticated, "urn:weak")))
				entered = s.startAtLogin(strong)
				s.requireError(s.open(entered.returnUrl), wicket.AuthorizeErrorsUnmetAuthenticationRequirements)

				// Not satisfied, and nothing shows the visit.
				entered = s.startAtLogin(strong)
				s.logins = 0
				s.requireError(s.open(s.withoutReceipt(entered.returnUrl)), wicket.AuthorizeErrorsUnmetAuthenticationRequirements)
				a.Zero(s.logins)

				// An expired receipt leads to the login page once more.
				entered = s.startAtLogin(strong)
				time.Sleep(31 * time.Minute)
				again := s.open(entered.returnUrl)
				s.requirePage(again, "login")
				s.requireError(s.open(again.returnUrl), wicket.AuthorizeErrorsUnmetAuthenticationRequirements)
			})
		})
	}
}

// TestOrdinaryLoginCarriesNoReceipt: a request that asks for nothing special
// has the return URL it always had.
func TestOrdinaryLoginCarriesNoReceipt(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		t.Run(string(form), func(t *testing.T) {
			t.Parallel()
			inBubble(t, sceneOptions{form: form}, func(t *testing.T, s *loginScene) {
				entered := s.startAtLogin(nil)
				require.Empty(t, s.receiptOf(entered.returnUrl))
				s.authenticate("alice")
				s.requireCode(s.open(entered.returnUrl))
			})
		})
	}
}

// TestPushedRequestSurvivesNoRefusal: an answer to the client consumes the
// pushed request.
func TestPushedRequestSurvivesNoRefusal(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{form: formPushed}, func(t *testing.T, s *loginScene) {
		s.authenticate("alice")
		entered := s.startAtLogin(loginParameters(promptParameter, "login"))
		s.requireLoginRequired(s.open(entered.returnUrl))
		time.Sleep(time.Second)
		s.authenticate("alice")
		s.requireError(s.open(entered.returnUrl), wicket.AuthorizeErrorsInvalidRequestUri)
	})
}

func TestPushedRequestOutlivesItsInteractionTime(t *testing.T) {
	t.Parallel()
	for _, prompt := range []string{"login", "create"} {
		inBubble(t, sceneOptions{form: formPushed, configure: func(root *di.Root) {
			root.ServerConfig().EnablePushedAuthorizationRequests(pushedauth.Options{})
		}}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			entered := s.start(loginParameters(promptParameter, prompt))
			require.NotEmpty(t, entered.returnUrl)
			time.Sleep(15 * time.Minute)
			s.authenticate("alice")
			s.requireError(s.open(entered.returnUrl), wicket.AuthorizeErrorsInvalidRequestUri)
		})
	}
}

// TestConcurrentReturns opens the return URLs of many browsers at once.
func TestConcurrentReturns(t *testing.T) {
	t.Parallel()
	inBubble(t, sceneOptions{}, func(t *testing.T, s *loginScene) {
		type visit struct {
			browser   *http.Client
			returnUrl string
			login     bool
		}
		var visits []visit
		for i := range 20 {
			s.newBrowser()
			s.authenticate(fmt.Sprintf("user-%d", i))
			time.Sleep(time.Minute)
			v := visit{browser: s.browser, login: i%2 == 0}
			v.returnUrl = s.startAtLogin(loginParameters(promptParameter, "login")).returnUrl
			time.Sleep(time.Second)
			if v.login {
				s.authenticate(fmt.Sprintf("user-%d", i))
			}
			visits = append(visits, v)
		}
		results := make(chan string, len(visits))
		for _, v := range visits {
			go func() {
				response, err := v.browser.Get(sceneBase + v.returnUrl)
				if err != nil {
					results <- err.Error()
					return
				}
				location := response.Header.Get("Location")
				if strings.Contains(location, "code=") != v.login || strings.Contains(location, "error=login_required") == v.login {
					results <- location
					return
				}
				results <- ""
			}()
		}
		var unexpected []string
		for range visits {
			if result := <-results; result != "" {
				unexpected = append(unexpected, result)
			}
		}
		require.Empty(t, unexpected)
	})
}

// TestDeniedConsentAfterRequiredLogin: the pages of the host can still read
// the request behind the return URL, and their answer reaches the callback.
func TestDeniedConsentAfterRequiredLogin(t *testing.T) {
	t.Parallel()
	for _, form := range requestForms {
		inBubble(t, sceneOptions{form: form, client: requireConsent}, func(t *testing.T, s *loginScene) {
			s.authenticate("alice")
			entered := s.startAtLogin(loginParameters(promptParameter, "login"))
			s.consent(entered.returnUrl, "deny")
			s.requireError(s.open(entered.returnUrl), wicket.AuthorizeErrorsAccessDenied)
		})
	}
}
