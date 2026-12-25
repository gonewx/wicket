// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package checksession

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket/internal/sessionstate"
	"github.com/gonewx/wicket/models/messages"
)

// The tests below run the script of the page the server sends with Node.
// They are skipped without it; the continuous integration of this repository
// runs them by name with the Node of mise.toml, where a skip fails.

const vectorSalt = "000102030405060708090a0b0c0d0e0f"

var (
	vectorSession = strings.Repeat("0123456789ABCDEF", 4)
	vectorState   = sessionstate.BrowserState(vectorSession)
)

// valueFor computes session_state from its definition, for any browser state.
func valueFor(client, origin, state, salt string) string {
	sum := sha256.Sum256([]byte(client + " " + origin + " " + state + " " + salt))
	return base64.RawURLEncoding.EncodeToString(sum[:]) + "." + salt
}

func TestCheckSessionFlow(t *testing.T) {
	requireNode(t)

	for _, revoking := range []bool{false, true} {
		run := func(name string, test func(*testing.T, *scene)) {
			t.Run(fmt.Sprintf("%s, revocation %t", name, revoking), func(t *testing.T) {
				t.Parallel()
				test(t, newScene(t, revoking))
			})
		}

		run("sign-in and sign-out", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			f.requireStatus(t, "unchanged", value)
			f.requireStatus(t, "unchanged", f.sessionState(t, "prompt", "none"))
			f.logout(t)
			f.requireStatus(t, "changed", value)
		})

		run("another user", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			former := f.sessionState(t)
			require.NoError(t, f.Login("bob"))
			current := f.sessionState(t)
			f.requireStatus(t, "changed", former)
			f.requireStatus(t, "unchanged", current)
		})

		run("same user again", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			require.NoError(t, f.Login("alice"))
			f.requireStatus(t, "unchanged", value)
			f.requireStatus(t, "unchanged", f.sessionState(t))
		})

		run("sign-out, then sign-in", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			f.logout(t)
			require.NoError(t, f.Login("alice"))
			f.requireStatus(t, "changed", value)
			f.requireStatus(t, "unchanged", f.sessionState(t))
		})

		run("state cookie missing", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			f.forget(stateCookieName)
			f.requireStatus(t, "changed", value)
			current := f.sessionState(t, "prompt", "none")
			require.Equal(t, []string{stateCookieName}, f.browser.lastWrites())
			f.requireStatus(t, "unchanged", current)
			f.requireStatus(t, "unchanged", f.sessionState(t, "prompt", "none"))
			require.Empty(t, f.browser.lastWrites())
		})

		run("error responses", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			silent := parameters(consentClient, "prompt", "none")
			response := f.authorize(t, silent)
			require.Equal(t, "consent_required", response.Get("error"))
			require.Equal(t, "unchanged", f.ask(t, consentClient, rpOrigin, response.Get("session_state")))

			response = f.authorize(t, f.push(t, consentClient, silent))
			require.Equal(t, "consent_required", response.Get("error"))
			require.Equal(t, "unchanged", f.ask(t, consentClient, rpOrigin, response.Get("session_state")))

			f.ConsentResponse = &messages.ConsentResponse{ScopesValuesConsented: []string{"api"}}
			response = f.authorize(t, parameters(hybridClient, "scope", "openid api"))
			require.Equal(t, "invalid_target", response.Get("error"))
			require.Equal(t, "unchanged", f.ask(t, hybridClient, rpOrigin, response.Get("session_state")))
		})

		run("redirect URI spelled another way", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			f.requireStatus(t, "unchanged", f.sessionState(t, "redirect_uri", spelledCallback))
		})

		run("another origin or client", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			f.requireStatus(t, "unchanged", value)
			for _, origin := range []string{"https://other.example", "http://rp.example", "https://rp.example:8443"} {
				require.Equal(t, "changed", f.ask(t, implicitClient, origin, value))
			}
			require.Equal(t, "changed", f.ask(t, consentClient, rpOrigin, value))
		})

		// An instance of a version without the state cookie clears the session
		// cookie only: rolling this version out directly has that limit.
		run("signed out by an instance of the former version", func(t *testing.T, f *scene) {
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			f.RemoveLoginCookie()
			f.forget(sessionCookieName)
			f.requireStatus(t, "unchanged", value)
		})

		run("deployed in two steps", func(t *testing.T, f *scene) {
			f.Options.ServerSideSessions.DisableCheckSessionState = true
			require.NoError(t, f.Login("alice"))
			value := f.sessionState(t)
			f.requireStatus(t, "error", value)
			f.RemoveLoginCookie()
			f.forget(sessionCookieName)
			f.Options.ServerSideSessions.DisableCheckSessionState = false
			f.requireStatus(t, "changed", value)

			for name, leave := range map[string]func(){
				"sign-out":     func() { f.logout(t) },
				"another user": func() { require.NoError(t, f.Login("bob")) },
			} {
				require.NoError(t, f.Login("alice"))
				value := f.sessionState(t)
				f.requireStatus(t, "unchanged", value)
				f.Options.ServerSideSessions.DisableCheckSessionState = true
				leave()
				f.Options.ServerSideSessions.DisableCheckSessionState = false
				require.Equal(t, "changed", f.ask(t, implicitClient, rpOrigin, value), name)
				f.logout(t)
			}
		})
	}

	t.Run("expired session within the retention", func(t *testing.T) {
		t.Parallel()
		f := newScene(t, true)
		require.NoError(t, f.Login("alice"))
		value := f.sessionState(t)
		f.expireSession(t, "alice")
		f.forget(stateCookieName) // it expires with the session
		f.requireStatus(t, "changed", value)
		renewed := f.sessionState(t, "prompt", "none")
		f.requireStatus(t, "unchanged", value)
		f.requireStatus(t, "unchanged", renewed)
	})

	t.Run("expired session without revocation", func(t *testing.T) {
		t.Parallel()
		f := newScene(t, false)
		require.NoError(t, f.Login("alice"))
		value := f.sessionState(t)
		f.expireSession(t, "alice")
		response := f.authorize(t, parameters(implicitClient, "prompt", "none"))
		require.Empty(t, response.Get("error"))
		require.NotContains(t, response, "session_state")
		require.NotContains(t, tokenClaims(t, response.Get("id_token")), "sid")
		require.Equal(t, []string{sessionCookieName + " cleared", stateCookieName + " cleared"}, f.browser.lastWrites())
		f.requireStatus(t, "changed", value)
	})
}

// stateCookies are the cookies of a browser holding these state cookies, among
// others whose names look alike.
func stateCookies(values ...string) []string {
	cookies := []string{"theme=dark"}
	for _, value := range values {
		cookies = append(cookies, stateCookieName+"="+value)
	}
	return append(cookies, stateCookieName+"x="+vectorState)
}

// statuses are the replies to the messages of a visit.
func (v visit) statuses(t *testing.T, result outcome) []string {
	t.Helper()
	got := []string{}
	for i, answer := range result.Answers {
		got = append(got, answer.status(t, v.Messages[i].origin))
	}
	return got
}

func TestCheckSessionScript(t *testing.T) {
	requireNode(t)

	page := newScene(t, false).page(t)
	present := stateCookies(vectorState)
	right := message{data: "web " + valueFor("web", rpOrigin, vectorState, vectorSalt), origin: rpOrigin}
	wrong := message{data: "web " + valueFor("web", rpOrigin, sessionstate.BrowserState("another"), vectorSalt), origin: rpOrigin}

	t.Run("agrees with the server", func(t *testing.T) {
		visited := visit{Page: page, Cookies: present, Messages: []message{
			{data: "web Yor_1GJfDt_aLr30rXEnY-UEo1XMFaztoxwK3HdKDTc." + vectorSalt, origin: "https://rp.example"},
			{data: "client one W_5HVh9kybgQJmhtTS7f--rL_gxKbChhEJJqIA-kmx8." + vectorSalt, origin: "https://rp.example:8443"},
		}}
		random := rand.New(rand.NewPCG(2026, 12))
		for length := 1; length <= 100; length++ {
			client := make([]byte, length)
			for i := range client {
				client[i] = byte(' ' + random.IntN('~'-' '+1))
			}
			origin := fmt.Sprintf("https://%x.example:%d", random.Uint64(), 1024+random.IntN(60000))
			value := sessionstate.New(string(client), origin+"/callback", vectorSession)
			visited.Messages = append(visited.Messages, message{data: string(client) + " " + value, origin: origin})
		}
		for i, status := range visited.statuses(t, open(t, visited)[0]) {
			require.Equal(t, "unchanged", status, "%v", visited.Messages[i])
		}
	})

	t.Run("malformed messages", func(t *testing.T) {
		hash, salt := strings.Repeat("a", 43), vectorSalt
		bad := []message{{noData: true, origin: rpOrigin}}
		for _, data := range []any{
			"", " ", "web", "web ", hash + "." + salt, " " + hash + "." + salt,
			"web " + hash + salt, "web " + hash, "web " + hash + ".", "web ." + salt,
			"web " + hash[1:] + "." + salt, "web " + hash + "a." + salt, "web " + hash + "==." + salt,
			"web " + hash[1:] + "+." + salt, "web " + hash + "." + salt[1:], "web " + hash + "." + salt + "0",
			"web " + hash + "." + salt[1:] + "g", "web " + hash + "." + salt + "\n", "web " + hash + "." + salt + " ",
			"w\tb " + hash + "." + salt, "wéb " + hash + "." + salt,
			map[string]any{"client_id": "web"}, []any{"web " + hash + "." + salt}, 42, true, nil,
		} {
			bad = append(bad, message{data: data, origin: rpOrigin})
		}
		for _, cookies := range [][]string{nil, present} {
			visited := visit{Page: page, Cookies: cookies, Messages: bad}
			result := open(t, visited)[0]
			for i, status := range visited.statuses(t, result) {
				require.Equal(t, "error", status, "%v", bad[i])
				require.Zero(t, result.Answers[i].Reads, "judged before the cookie is read")
			}
		}
	})

	t.Run("length limit", func(t *testing.T) {
		// The longest message has room for the = the former format ends with.
		sized := func(clientId int, suffix string) message {
			client := strings.Repeat("c", clientId)
			hash, salt, _ := strings.Cut(valueFor(client, rpOrigin, vectorState, vectorSalt), ".")
			return message{data: client + " " + hash + suffix + "." + salt, origin: rpOrigin}
		}
		f := newScene(t, false)
		for _, limit := range []int{100, 20, 300} {
			f.Options.InputLengthRestrictions.ClientId = limit
			sent := []message{sized(limit, ""), sized(limit, "="), sized(limit+1, "="), sized(limit+2, ""), sized(2_000_000, "")}
			require.Len(t, sent[1].data, limit+78)
			require.Len(t, sent[2].data, limit+79)
			for _, tc := range []struct {
				cookies []string
				want    []string
			}{
				{present, []string{"unchanged", "changed", "error", "error", "error"}},
				{nil, []string{"changed", "changed", "error", "error", "error"}},
			} {
				visited := visit{Page: f.page(t), Cookies: tc.cookies, Messages: sent}
				result := open(t, visited)[0]
				require.Equal(t, tc.want, visited.statuses(t, result), "limit %d", limit)
				for _, answer := range result.Answers[2:] {
					require.Zero(t, answer.Reads, "the cookie is not read")
				}
			}
		}
	})

	t.Run("former format", func(t *testing.T) {
		hash, salt, _ := strings.Cut(valueFor("web", rpOrigin, vectorState, vectorSalt), ".")
		visited := visit{Page: page, Cookies: present, Messages: []message{
			{data: "web " + hash + "=." + salt, origin: rpOrigin},
			{data: "web " + hash + "." + strings.ToUpper(salt), origin: rpOrigin},
			{data: "web " + hash + "=." + strings.ToUpper(salt), origin: rpOrigin},
		}}
		require.Equal(t, []string{"changed", "changed", "changed"}, visited.statuses(t, open(t, visited)[0]))
	})

	t.Run("storage access", func(t *testing.T) {
		for _, tc := range []struct {
			access  string
			cookies []string
			reject  bool
			want    []string
		}{
			{"granted", present, false, []string{"unchanged", "changed"}},
			{"granted", nil, false, []string{"changed", "changed"}},
			{"denied", present, false, []string{"error", "error"}},
			{"denied", nil, false, []string{"error", "error"}},
			{"rejects", present, false, []string{"error", "error"}},
			{"rejects", nil, false, []string{"error", "error"}},
			{"throws", present, false, []string{"error", "error"}},
			{"throws", nil, false, []string{"error", "error"}},
			{"absent", present, false, []string{"unchanged", "changed"}},
			{"absent", nil, false, []string{"changed", "changed"}},
			{"absent", present, true, []string{"error", "error"}},
			{"absent", nil, true, []string{"error", "error"}},
		} {
			visited := visit{Page: page, Cookies: tc.cookies, RejectCookies: tc.reject, StorageAccess: tc.access, Messages: []message{right, wrong}}
			result := open(t, visited)[0]
			require.Equal(t, tc.want, visited.statuses(t, result), "%s, %d cookies, rejected %t", tc.access, len(tc.cookies), tc.reject)
			for _, answer := range result.Answers {
				require.Equal(t, tc.access != "absent", answer.Queries == 1, "asked once with every message")
			}
		}
	})

	t.Run("write probe", func(t *testing.T) {
		visits := []visit{
			{Page: page, Cookies: present, Messages: []message{right, wrong}},
			{Page: page, Cookies: present, Messages: []message{right, wrong}},
			{Page: page, Cookies: present, RejectCookies: true, Messages: []message{right, wrong}},
		}
		results := open(t, visits...)
		names := []string{}
		for _, result := range results[:2] {
			require.Equal(t, present, result.Loaded.Cookies, "no probe is left")
			require.Len(t, result.Loaded.Writes, 2)
			name, _, _ := strings.Cut(result.Loaded.Writes[0], "=")
			require.Regexp(t, `^wicket\.session\.state\.probe\.[0-9a-z]+$`, name)
			names = append(names, name)
			for i, age := range []string{"Max-Age=60", "Max-Age=0"} {
				require.True(t, strings.HasPrefix(result.Loaded.Writes[i], name+"="))
				require.True(t, strings.HasSuffix(result.Loaded.Writes[i], "; Path=/; SameSite=Lax; "+age), result.Loaded.Writes[i])
			}
			for _, answer := range result.Answers {
				require.Zero(t, answer.Writes, "probed once per load")
			}
		}
		require.NotEqual(t, names[0], names[1], "frames do not share a probe")
		require.Equal(t, []string{"unchanged", "changed"}, visits[0].statuses(t, results[0]))
		require.Equal(t, []string{"error", "error"}, visits[2].statuses(t, results[2]))
	})

	t.Run("not available", func(t *testing.T) {
		for name, configure := range map[string]func(*scene){
			"disabled":       func(f *scene) { f.Options.ServerSideSessions.DisableCheckSessionState = true },
			"sessions off":   func(f *scene) { f.Options.ServerSideSessions.Enabled = false },
			"name not valid": func(f *scene) { f.Options.Authentication.CheckSessionCookieName = "op state" },
		} {
			f := newScene(t, false)
			configure(f)
			visited := visit{Page: f.page(t), Cookies: append([]string{"op state=" + vectorState}, present...), Messages: []message{right, wrong}}
			result := open(t, visited)[0]
			require.Equal(t, []string{"error", "error"}, visited.statuses(t, result), name)
			require.Empty(t, result.Loaded.Writes, name)
		}
	})

	t.Run("tells nothing without the state", func(t *testing.T) {
		guesses := []message{}
		for _, state := range []string{"", "undefined", "null", "false", "0", "malformed", strings.Repeat("A", 43), strings.Repeat("0", 43), "error"} {
			guesses = append(guesses, message{data: "web " + valueFor("web", rpOrigin, state, vectorSalt), origin: rpOrigin})
		}
		for name, cookies := range map[string][]string{
			"missing":   {"theme=dark"},
			"empty":     stateCookies(""),
			"malformed": stateCookies("malformed"),
			"signed in": present,
		} {
			visited := visit{Page: page, Cookies: cookies, Messages: guesses}
			result := open(t, visited)[0]
			for i, status := range visited.statuses(t, result) {
				require.Equal(t, "changed", status, "%s: %v", name, guesses[i])
				require.Equal(t, []int{1, 1, 0}, []int{result.Answers[i].Reads, result.Answers[i].Queries, result.Answers[i].Writes}, name)
			}
		}
	})

	t.Run("computes the same for every number of state cookies", func(t *testing.T) {
		values := []string{vectorState}
		for i := range 4 {
			values = append(values, sessionstate.BrowserState(fmt.Sprint("other ", i)))
		}
		client := strings.Repeat("c", 100)
		longest := message{data: client + " " + valueFor(client, rpOrigin, vectorState, vectorSalt), origin: rpOrigin}
		overlong := message{data: client + "ccc " + valueFor(client+"ccc", rpOrigin, vectorState, vectorSalt), origin: rpOrigin}
		messages := []message{right, wrong, longest, overlong, {data: "web", origin: rpOrigin}}
		for count := range len(values) + 1 {
			result := open(t, visit{Page: page, Cookies: stateCookies(values[:count]...), Messages: messages})[0]
			hashed := []int{}
			for _, answer := range result.Answers {
				hashed = append(hashed, answer.Hashed)
			}
			full := func(client string) int { return 4 * len(client+" "+rpOrigin+" "+vectorState+" "+vectorSalt) }
			require.Equal(t, []int{full("web"), full("web"), full(client), 0, 0}, hashed, "%d cookies", count)
		}
	})

	t.Run("several state cookies", func(t *testing.T) {
		others := []string{}
		for i := range 4 {
			others = append(others, sessionstate.BrowserState(fmt.Sprint("other ", i)))
		}
		for position := range 5 {
			want := "unchanged"
			if position == 4 {
				want = "changed" // a limit: only four values are compared
			}
			values := slices.Insert(slices.Clone(others), position, vectorState)
			visited := visit{Page: page, Cookies: stateCookies(values...), Messages: []message{right}}
			require.Equal(t, []string{want}, visited.statuses(t, open(t, visited)[0]), "position %d", position+1)
		}
		none := visit{Page: page, Cookies: stateCookies(others...), Messages: []message{right}}
		require.Equal(t, []string{"changed"}, none.statuses(t, open(t, none)[0]))
		invalid := visit{Page: page, Cookies: stateCookies("", "a", "b", "c", "d", vectorState), Messages: []message{right}}
		require.Equal(t, []string{"unchanged"}, invalid.statuses(t, open(t, invalid)[0]), "values that are not valid do not count")
	})

	t.Run("senders", func(t *testing.T) {
		ignored := []message{}
		for _, m := range []message{{origin: rpOrigin, from: "self"}, {origin: rpOrigin, from: "none"}, {origin: "null"}, {origin: ""}, {origin: "file://"}, {origin: "app://rp.example"}} {
			for _, data := range []any{right.data, "malformed"} {
				m.data = data
				ignored = append(ignored, m)
			}
		}
		result := open(t, visit{Page: page, Cookies: present, Messages: ignored})[0]
		for i, answer := range result.Answers {
			require.Empty(t, answer.Replies, "%+v", ignored[i])
			require.Zero(t, answer.Reads)
		}
		answered := visit{Page: page, Cookies: present, Messages: []message{right, {data: right.data, origin: "http://localhost:3000"}, {data: 1, origin: "http://other.example"}}}
		require.Equal(t, []string{"unchanged", "changed", "error"}, answered.statuses(t, open(t, answered)[0]))
	})

	t.Run("not in a frame", func(t *testing.T) {
		results := open(t, visit{Page: page, Cookies: present, TopLevel: true, Messages: []message{right}}, visit{Page: page, Cookies: present})
		require.Empty(t, results[0].Listeners)
		require.Empty(t, results[0].Loaded.Writes)
		require.Empty(t, results[0].Answers[0].Replies)
		require.Equal(t, []string{"message"}, results[1].Listeners)
	})
}
