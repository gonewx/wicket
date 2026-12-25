// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package authorize

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	storage_models "github.com/gonewx/wicket/storage/models"
)

// element is a start tag, or a comment, of a page as a browser reads it.
type element struct {
	name       string
	attributes map[string]string
	// text is the content of a script.
	text string
}

// elementsOf reads the start tags of page: quoted attribute values may hold
// any character but their quote, and character references are resolved.
func elementsOf(page string) []element {
	var found []element
	space := func(c byte) bool { return strings.IndexByte(" \t\r\n\f/", c) >= 0 }
	for at := 0; at < len(page); {
		open := strings.IndexByte(page[at:], '<')
		if open < 0 || at+open+1 >= len(page) {
			break
		}
		at += open + 1
		if page[at] == '!' || page[at] == '?' {
			found = append(found, element{name: string(page[at])})
			continue
		}
		if page[at] < 'A' {
			continue
		}
		start := at
		for at < len(page) && !space(page[at]) && page[at] != '>' {
			at++
		}
		tag := element{name: strings.ToLower(page[start:at]), attributes: map[string]string{}}
		for at < len(page) && page[at] != '>' {
			if space(page[at]) {
				at++
				continue
			}
			start = at
			for at < len(page) && !space(page[at]) && page[at] != '>' && page[at] != '=' {
				at++
			}
			name, value := page[start:at], ""
			if at < len(page) && page[at] == '=' {
				at++
				if at < len(page) && (page[at] == '\'' || page[at] == '"') {
					length := strings.IndexByte(page[at+1:], page[at])
					if length < 0 {
						length = len(page) - at - 2
					}
					value = page[at+1 : at+1+length]
					at += length + 2
				} else {
					start = at
					for at < len(page) && !space(page[at]) && page[at] != '>' {
						at++
					}
					value = page[start:at]
				}
			}
			tag.attributes[strings.ToLower(name)] = html.UnescapeString(value)
		}
		if tag.name == "script" && at < len(page) {
			tag.text, _, _ = strings.Cut(page[at+1:], "</script>")
			at += len(tag.text)
		}
		found = append(found, tag)
	}
	return found
}

// requireFormPost asserts that page holds the form of the server and nothing
// else, that it posts to action, and returns the values it posts.
func requireFormPost(t *testing.T, page string, action string) url.Values {
	t.Helper()
	a := require.New(t)
	posted := url.Values{}
	var names []string
	for _, tag := range elementsOf(page) {
		attributes := slices.Sorted(maps.Keys(tag.attributes))
		switch tag.name {
		case "input":
			a.Equal([]string{"name", "type", "value"}, attributes)
			a.Equal("hidden", tag.attributes["type"])
			posted.Add(tag.attributes["name"], tag.attributes["value"])
			continue
		case "form":
			a.Equal([]string{"action", "method"}, attributes, page)
			a.Equal("post", tag.attributes["method"])
			a.Equal(action, tag.attributes["action"])
		case "script":
			a.Empty(attributes)
			digest := sha256.Sum256([]byte(tag.text))
			a.Equal("orD0/VhH8hLqrLxKHD/HUEMdwqX6/0ve7c5hspX5VJ8=", base64.StdEncoding.EncodeToString(digest[:]))
		}
		names = append(names, tag.name)
	}
	a.Equal([]string{"html", "head", "meta", "base", "body", "form", "noscript", "button", "script"}, names, page)
	return posted
}

// TestFormPostPageKeepsTheRedirectUri: whatever characters the registered
// address holds, the page posts to that address and has no other content.
func TestFormPostPageKeepsTheRedirectUri(t *testing.T) {
	t.Parallel()
	for _, query := range []string{
		"a=1&b=2",
		"a='",
		"a=' onsubmit='x",
		`a="`,
		"a=<",
		"a=>",
		"a='><h1>title</h1><form action='https://other.example/",
		"a=1&copy=1",
		"a=1&copy;=1&amp;=2",
		"a='></form>",
		"a='><!--",
		"a=%27%3C%22&b=%26amp%3B",
	} {
		t.Run(query, func(t *testing.T) {
			t.Parallel()
			redirect := sceneRedirect + "?" + query
			register := func(client *storage_models.Client) { client.RedirectUris = []string{redirect} }
			inBubble(t, sceneOptions{client: register}, func(t *testing.T, s *loginScene) {
				values := url.Values{
					wicket.AuthorizeRequestRedirectUri:  {redirect},
					wicket.AuthorizeRequestResponseMode: {wicket.ResponseModesFormPost},
					wicket.AuthorizeRequestState:        {"'><state"},
				}
				failed := cloneParameters(values)
				failed.Set(promptParameter, "none")
				posted := requireFormPost(t, s.start(failed).body, redirect)
				require.Equal(t, wicket.AuthorizeErrorsLoginRequired.Error(), posted.Get("error"))
				require.Equal(t, "'><state", posted.Get("state"))

				s.authenticate("alice")
				posted = requireFormPost(t, s.start(values).body, redirect)
				require.NotEmpty(t, posted.Get("code"))
				status, answer := s.exchange(posted.Get("code"), url.Values{"redirect_uri": {redirect}})
				require.Equal(t, 200, status, "%v", answer)
			})
		})
	}
}
