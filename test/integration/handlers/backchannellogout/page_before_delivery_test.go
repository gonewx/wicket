// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

// hangingParty is a back-channel logout receiver that answers only when it is
// released.
type hangingParty struct {
	server *httptest.Server
	// reached is closed once the logout token has arrived.
	reached chan struct{}
	release func()
	// answered receives the logout token when the party was released, and ""
	// when the provider gave up first.
	answered chan string
}

func newHangingParty(t *testing.T) *hangingParty {
	t.Helper()
	released := make(chan struct{})
	party := &hangingParty{
		reached:  make(chan struct{}),
		release:  sync.OnceFunc(func() { close(released) }),
		answered: make(chan string, 1),
	}
	party.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		close(party.reached)
		select {
		case <-released:
			party.answered <- r.PostForm.Get("logout_token")
		case <-r.Context().Done():
			party.answered <- ""
		}
	}))
	t.Cleanup(party.server.Close)
	t.Cleanup(party.release)
	return party
}

// await returns the next value of c, or its zero value once c is closed. It
// fails the test when neither comes.
func await[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-c:
		return value
	case <-time.After(20 * time.Second):
		t.Fatalf("%s did not happen", what)
		panic("unreachable")
	}
}

// signOutWithHangingParty signs bob in to a client whose back channel hangs
// and to one with a front-channel address, and signs him out. It returns the
// address of the callback iframe.
func signOutWithHangingParty(t *testing.T) (*integration_common.WicketPipeline, *hangingParty, string) {
	t.Helper()
	party := newHangingParty(t)
	hanging := relyingPartyClient("rp1", nil)
	hanging.BackChannelLogoutUri = party.server.URL
	front := relyingPartyClient("rp2", nil)
	front.FrontChannelLogoutUri = "https://rp2/signout"
	pipeline := newSessionPipeline(t, []*storage_models.Client{hanging, front}...)
	t.Cleanup(pipeline.TestServer.Close)

	require.NoError(t, pipeline.Login("bob"))
	issueIdentityToken(t, pipeline, "rp1")
	frameUrl := signOut(t, pipeline, issueIdentityToken(t, pipeline, "rp2"))
	require.NotEmpty(t, frameUrl)
	return pipeline, party, frameUrl
}

// The page with the front-channel iframes is there while a relying party does
// not answer its back-channel notification; the response ends after it did.
func TestFrontChannelPageArrivesWhileARelyingPartyHangs(t *testing.T) {
	pipeline, party, frameUrl := signOutWithHangingParty(t)

	response, err := pipeline.BrowserClient.Get(frameUrl)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	page := bufio.NewReader(response.Body)
	line, err := page.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "<iframe")
	require.Contains(t, line, "https://rp2/signout")

	await(t, party.reached, "the back-channel request")
	party.release()

	_, err = io.ReadAll(page)
	require.NoError(t, err)
	select {
	case token := <-party.answered:
		require.NotEmpty(t, token, "the relying party received its logout token")
	default:
		t.Fatal("the provider was no longer waiting for the relying party when the page arrived, or ended the response without waiting")
	}
}

// A browser that leaves once it has the page does not cut the delivery short.
func TestDeliveryOutlivesTheBrowser(t *testing.T) {
	pipeline, party, frameUrl := signOutWithHangingParty(t)
	callback := make(chan context.Context, 1)
	handler := pipeline.TestServer.Config.Handler
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callback <- r.Context()
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(host.Close)

	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.Replace(frameUrl, pipeline.TestServer.URL, host.URL, 1), nil)
	require.NoError(t, err)
	response, err := pipeline.BrowserClient.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	line, err := bufio.NewReader(response.Body).ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, line, "<iframe")

	await(t, party.reached, "the back-channel request")
	leave()
	await(t, (<-callback).Done(), "the end of the request")
	party.release()
	require.NotEmpty(t, await(t, party.answered, "the answer of the relying party"), "the relying party still receives its logout token")
}
