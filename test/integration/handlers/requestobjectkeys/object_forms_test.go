// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package requestobjectkeys

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket"
	config_options "github.com/gonewx/wicket/config/options"
	storage_models "github.com/gonewx/wicket/storage/models"
	integration_common "github.com/gonewx/wicket/test/integration/common"
)

const objectAddress = "https://objects.example/object"

// objectHost answers every request with the object.
type objectHost struct{ object string }

func (h *objectHost) RoundTrip(*http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	_, _ = io.WriteString(recorder, h.object)
	return recorder.Result(), nil
}

// formScene is a scene of a client with one ES256 key that sends objects the
// test writes itself.
type formScene struct {
	*scene
	key  integration_common.TokenKey
	host *objectHost
	log  *integration_common.LogText
}

func newFormScene(t *testing.T, r registration, asymmetric bool) *formScene {
	t.Helper()
	private := signingKeys().ec[0]
	s := &formScene{key: integration_common.TokenKey{Private: private, Algorithm: "ES256"}, host: &objectHost{}, log: &integration_common.LogText{}}
	r.algorithm, r.key = jwa.ES256(), private
	if r.published == "" {
		r.secrets = []*storage_models.Secret{jwkSecret(publicJwk(t, private, nil))}
	}
	r.configure = func(p *integration_common.WicketPipeline) {
		godi.GetRequired[*config_options.WicketOptions](p.Root).Endpoints.EnableJwtRequestUri = true
		p.Root.ServerConfig().SetJwtRequestUriHttpClient(&http.Client{Transport: s.host})
		p.Root.ServerConfig().SetLogger(slog.New(slog.NewTextHandler(s.log, nil)))
	}
	s.scene = newScene(t, r, asymmetric)
	return s
}

// objectEntry is an endpoint that takes a request object.
type objectEntry struct {
	name string
	// issue returns a new object the endpoint accepts.
	issue func(*formScene) string
	// send reports whether the endpoint accepts object, and checks its answer
	// when it does not.
	send func(s *formScene, object string) bool
	// logged says that the endpoint logs a refusal.
	logged bool
	// spaces says that it takes an object with white space around it that is
	// no line break.
	spaces bool
}

// authorizeWith sends the browser with extra and returns whether it reaches
// the login page.
func (s *formScene) authorizeWith(extra url.Values, code, description string) bool {
	s.t.Helper()
	address, err := s.pipeline.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{ClientId: clientId, ResponseType: "id_token", Extra: extra})
	require.NoError(s.t, err)
	s.pipeline.LoginRequest, s.pipeline.ErrorMessage = nil, nil
	response, err := s.pipeline.BrowserClient.Get(address.String())
	require.NoError(s.t, err)
	require.NoError(s.t, response.Body.Close())
	if s.pipeline.ErrorMessage == nil {
		require.NotNil(s.t, s.pipeline.LoginRequest)
		return true
	}
	require.Nil(s.t, s.pipeline.LoginRequest)
	require.Equal(s.t, code, s.pipeline.ErrorMessage.Error)
	require.Equal(s.t, description, s.pipeline.ErrorMessage.ErrorDescription)
	return false
}

func (s *formScene) refusedWith(status int, body string, accepted int, code, description string) bool {
	s.t.Helper()
	if status == accepted {
		return false
	}
	require.Equal(s.t, http.StatusBadRequest, status, body)
	require.Equal(s.t, code, gjson.Get(body, "error").String(), body)
	require.Equal(s.t, description, gjson.Get(body, "error_description").String(), body)
	return true
}

var authorizeEntries = []objectEntry{
	{name: "request", logged: true, spaces: true, issue: func(s *formScene) string { return s.authorizeObject() }, send: func(s *formScene, object string) bool {
		return s.authorizeWith(url.Values{"request": {object}}, "invalid_request_object", "Invalid JWT request")
	}},
	{name: "request_uri", logged: true, issue: func(s *formScene) string { return s.authorizeObject() }, send: func(s *formScene, object string) bool {
		s.host.object = object
		return s.authorizeWith(url.Values{"request_uri": {objectAddress}}, "invalid_request_uri", "")
	}},
	{name: "pushed", logged: true, spaces: true, issue: func(s *formScene) string { return s.authorizeObject() }, send: func(s *formScene, object string) bool {
		status, body := s.post("/"+wicket.ProtocolRoutePathsPushedAuthorization, object)
		return !s.refusedWith(status, body, http.StatusCreated, "invalid_request_object", "Invalid JWT request")
	}},
}

// cibaEntry reads the object while request objects have to be signed
// asymmetrically.
var cibaEntry = objectEntry{name: "ciba", issue: func(s *formScene) string { return s.object(map[string]any{"login_hint": "bob"}) }, send: func(s *formScene, object string) bool {
	status, body := s.post(integration_common.BackchannelAuthenticationEndpoint, object)
	return !s.refusedWith(status, body, http.StatusOK, "invalid_request", "")
}}

func eachObjectEntry(t *testing.T, test func(t *testing.T, s *formScene, entry objectEntry)) {
	t.Helper()
	for name, asymmetric := range map[string]bool{"any algorithm": false, "asymmetric only": true} {
		entries := authorizeEntries
		if asymmetric {
			entries = append(entries[:len(entries):len(entries)], cibaEntry)
		}
		for _, entry := range entries {
			t.Run(name+"/"+entry.name, func(t *testing.T) {
				t.Parallel()
				test(t, newFormScene(t, registration{}, asymmetric), entry)
			})
		}
	}
}

func TestFormsOfARequestObject(t *testing.T) {
	eachObjectEntry(t, func(t *testing.T, s *formScene, entry objectEntry) {
		for _, form := range integration_common.TokenForms() {
			object := form.Of(s.key, entry.issue(s))
			s.log.Take()
			if accepted := entry.send(s, object); accepted != (form.Verdict == integration_common.TokenAccepted) {
				t.Errorf("%s: accepted %v", form.Name, accepted)
			}
			log := s.log.Take()
			if entry.logged {
				form.Verdict.RequireLogged(t, log, "request JWT validation failure", object)
			} else if form.Verdict != integration_common.TokenAccepted && log != "" {
				t.Errorf("%s: %s", form.Name, log)
			}
		}
	})
}

// A client that wrote white space around an object was read, and still is. It
// does not hide a crit header.
func TestWhiteSpaceAroundARequestObject(t *testing.T) {
	eachObjectEntry(t, func(t *testing.T, s *formScene, entry objectEntry) {
		for _, form := range integration_common.TokenForms() {
			if form.Verdict != integration_common.TokenWithCrit && form.Verdict != integration_common.TokenWithOtherContent && form.Name != "as it is" {
				continue
			}
			for _, space := range integration_common.WhiteSpaces() {
				want := form.Verdict == integration_common.TokenAccepted && (space.Break || entry.spaces)
				if accepted := entry.send(s, space.In(form.Of(s.key, entry.issue(s)))); accepted != want {
					t.Errorf("%s, %s: accepted %v", form.Name, space.Name, accepted)
				}
			}
		}
	})
}

// A parameter that is null in the object is refused and not taken from outside
// of it, also in a token inside.
func TestNullParameterInATokenInside(t *testing.T) {
	s := newFormScene(t, registration{}, false)
	for _, form := range integration_common.TokenForms() {
		if form.Name != "as it is" && form.Verdict != integration_common.TokenWithOtherContent {
			continue
		}
		object := form.Of(s.key, s.object(map[string]any{"client_id": clientId, "response_type": "id_token", "redirect_uri": redirectUri, "nonce": "nonce", "display": nil}))
		address, err := s.pipeline.CreateAuthorizeUrl(&integration_common.AuthorizeUrl{ClientId: clientId, ResponseType: "id_token", Extra: url.Values{"request": {object}, "display": {"popup"}}})
		require.NoError(t, err)
		s.pipeline.LoginRequest, s.pipeline.ErrorMessage = nil, nil
		response, err := s.pipeline.BrowserClient.Get(address.String())
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		if s.pipeline.ErrorMessage == nil {
			t.Errorf("%s: accepted, display %q", form.Name, s.pipeline.LoginRequest.DisplayMode)
		}
	}
}

// An object that is refused for its form is no reason to fetch keys.
func TestFormsOfARequestObjectAndTheJwksUri(t *testing.T) {
	s := newFormScene(t, registration{published: keySet(publicJwk(t, signingKeys().ec[0], nil))}, false)
	for _, form := range integration_common.TokenForms() {
		if form.Verdict == integration_common.TokenWithCrit || form.Verdict == integration_common.TokenWithOtherContent {
			if authorizeEntries[0].send(s, form.Of(s.key, s.authorizeObject())) {
				t.Errorf("%s: accepted", form.Name)
			}
		}
	}
	require.Zero(t, s.requests.Load())
	require.True(t, authorizeEntries[0].send(s, s.authorizeObject()))
	require.Equal(t, int64(1), s.requests.Load())
}

// An object that is refused for its form does not use up its jti.
func TestFormsOfARequestObjectAndItsJti(t *testing.T) {
	s := newFormScene(t, registration{}, true)
	object := cibaEntry.issue(s)
	for _, form := range integration_common.TokenForms() {
		if form.Verdict == integration_common.TokenWithCrit || form.Verdict == integration_common.TokenWithOtherContent {
			if cibaEntry.send(s, form.Of(s.key, object)) {
				t.Errorf("%s: accepted", form.Name)
			}
		}
	}
	require.True(t, cibaEntry.send(s, object), "the object itself")
	require.False(t, cibaEntry.send(s, object), "the object once more")
}
