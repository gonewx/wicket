// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/clientassertion"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/dpop"
	"github.com/gonewx/wicket/pushedauth"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	"github.com/gonewx/wicket/storage/models"
)

type anonymousRequest struct {
	name, method, path string
	header             http.Header
	form               string
	contentType        string
}

func authorization(value string) http.Header { return http.Header{"Authorization": {value}} }

// anonymousRequests are what somebody without any credential can send. The
// client_id of a client is no secret.
func anonymousRequests() []anonymousRequest {
	const (
		redirect  = "redirect_uri=https%3A%2F%2Fapp.example%2Fcb"
		challenge = "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
		authorize = "client_id=app&response_type=code&scope=openid&" + redirect + "&" + challenge
	)
	long := strings.Repeat("x", 5000)
	encode := base64.RawURLEncoding.EncodeToString
	jwt := func(header, payload string) string {
		return encode([]byte(header)) + "." + encode([]byte(payload)) + "." + encode([]byte("signature"))
	}
	foreign := jwt(`{"alg":"RS256","kid":"x","typ":"at+jwt"}`, `{"iss":"https://issuer.example","aud":"app","sub":"alice","client_id":"app"}`)
	unsigned := jwt(`{"alg":"none"}`, `{"sub":"alice","aud":"app"}`)
	assertion := "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion="

	var requests []anonymousRequest
	add := func(name, method, path string, header http.Header, form string) {
		requests = append(requests, anonymousRequest{name: name, method: method, path: path, header: header, form: form, contentType: formContentType})
	}
	token := func(name, form string) { add("token: "+name, "POST", "/connect/token", nil, form) }
	add("token: GET", "GET", "/connect/token", nil, "")
	token("no parameters", "")
	token("unknown client", "client_id=nobody&grant_type=client_credentials")
	token("long client id", "client_id="+long+"&grant_type=client_credentials")
	token("long secret", "client_id=web&client_secret="+long+"&grant_type=client_credentials")
	token("wrong secret", "client_id=web&client_secret=wrong&grant_type=client_credentials")
	token("no secret", "client_id=web&grant_type=client_credentials")
	add("token: not base64", "POST", "/connect/token", authorization("Basic !!!"), "grant_type=client_credentials")
	add("token: basic without colon", "POST", "/connect/token", authorization("Basic "+base64.StdEncoding.EncodeToString([]byte("web"))), "grant_type=client_credentials")
	add("token: basic not form encoded", "POST", "/connect/token", basic("web", "%zz"), "grant_type=client_credentials")
	add("token: basic, long client id", "POST", "/connect/token", basic(long, "x"), "grant_type=client_credentials")
	add("token: basic, long secret", "POST", "/connect/token", basic("web", long), "grant_type=client_credentials")
	add("token: basic, wrong secret", "POST", "/connect/token", basic("web", "wrong"), "grant_type=client_credentials")
	token("no grant type", "client_id=app")
	token("long grant type", "client_id=app&grant_type="+long)
	token("unknown grant type", "client_id=app&grant_type=unknown")
	token("repeated parameter", "client_id=app&grant_type=client_credentials&scope=a&scope=b")
	token("no code", "client_id=app&grant_type=authorization_code&"+redirect)
	token("long code", "client_id=app&grant_type=authorization_code&"+redirect+"&code="+long)
	token("unknown code", "client_id=app&grant_type=authorization_code&"+redirect+"&code=guess")
	token("code flow not allowed", "client_id=little&grant_type=authorization_code&"+redirect+"&code=guess")
	token("client credentials not allowed", "client_id=little&grant_type=client_credentials&scope=api.read")
	token("identity scope", "client_id=app&grant_type=client_credentials&scope=openid")
	token("offline access", "client_id=app&grant_type=client_credentials&scope=api.read+offline_access")
	token("unknown scope", "client_id=app&grant_type=client_credentials&scope=unknown")
	token("scope of others", "client_id=app&grant_type=client_credentials&scope=hidden")
	token("long scope", "client_id=app&grant_type=client_credentials&scope="+long)
	token("no username", "client_id=app&grant_type=password&password=x&scope=api.read")
	token("long username", "client_id=app&grant_type=password&password=x&scope=api.read&username="+long)
	token("password not supported", "client_id=app&grant_type=password&password=x&scope=api.read&username=alice")
	token("password not allowed", "client_id=little&grant_type=password&password=x&scope=api.read&username=alice")
	token("no refresh token", "client_id=app&grant_type=refresh_token")
	token("long refresh token", "client_id=app&grant_type=refresh_token&refresh_token="+long)
	token("unknown refresh token", "client_id=app&grant_type=refresh_token&refresh_token=guess")
	token("no device code", "client_id=app&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code")
	token("long device code", "client_id=app&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code="+long)
	token("unknown device code", "client_id=app&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=guess")
	token("resource with a device code", "client_id=app&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=guess&resource=https%3A%2F%2Fapi.example")
	token("device flow not allowed", "client_id=little&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=guess")
	token("unknown auth_req_id", "client_id=app&grant_type=urn%3Aopenid%3Aparams%3Agrant-type%3Aciba&auth_req_id=guess")
	token("malformed assertion", "client_id=signer&grant_type=client_credentials&"+assertion+"x")
	token("foreign assertion", "client_id=signer&grant_type=client_credentials&"+assertion+jwt(`{"alg":"RS256","kid":"other"}`, `{"iss":"signer","sub":"signer","aud":"https://issuer.example"}`))
	token("assertion with an unknown key", "client_id=signer&grant_type=client_credentials&"+assertion+jwt(`{"alg":"RS256","kid":"x"}`, `{"iss":"signer","sub":"signer"}`))
	add("token: invalid proof", "POST", "/connect/token", http.Header{"Dpop": {"x.y.z"}}, "client_id=app&grant_type=client_credentials&scope=api.read")
	token("large form", "client_id=app&pad="+strings.Repeat("x", 1<<20))

	revocation := func(name, form string) { add("revocation: "+name, "POST", "/connect/revocation", nil, form) }
	revocation("no token", "client_id=app")
	revocation("unknown token", "client_id=app&token=guess")
	revocation("foreign token", "client_id=app&token="+foreign)
	revocation("unknown client", "client_id=nobody&token=guess")
	revocation("wrong secret", "client_id=web&client_secret=wrong&token=guess")

	add("introspection: nobody", "POST", "/connect/introspect", nil, "token=guess")
	add("introspection: unknown API", "POST", "/connect/introspect", basic("nobody", "x"), "token=guess")
	add("introspection: wrong secret", "POST", "/connect/introspect", basic("orders", "wrong"), "token=guess")
	add("introspection: disabled API", "POST", "/connect/introspect", basic("closed", "secret"), "token=guess")
	add("introspection: no form", "GET", "/connect/introspect", nil, "")

	info := func(name, value string) { add("userinfo: "+name, "GET", "/connect/userinfo", authorization(value), "") }
	add("userinfo: no token", "GET", "/connect/userinfo", nil, "")
	info("unknown token", "Bearer guess")
	info("long token", "Bearer "+long)
	info("malformed token", "Bearer a.b.c")
	info("foreign token", "Bearer "+foreign)
	info("unsigned token", "Bearer "+unsigned)
	info("invalid proof", "DPoP "+foreign)
	add("userinfo: malformed form", "POST", "/connect/userinfo", nil, "access_token=%zz")

	device := func(name, form string) {
		add("device authorization: "+name, "POST", "/connect/deviceauthorization", nil, form)
	}
	device("unknown client", "client_id=nobody&scope=api.read")
	device("not allowed", "client_id=little&scope=api.read")
	device("unknown scope", "client_id=app&scope=unknown")
	device("long scope", "client_id=app&scope="+long)
	device("identity scope without openid", "client_id=app&scope=profile")

	page := func(name, query string) { add("authorize: "+name, "GET", "/connect/authorize?"+query, nil, "") }
	page("no parameters", "")
	page("unknown client", "client_id=nobody")
	page("long client id", "client_id="+long)
	page("unknown redirect", "client_id=app&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fother.example")
	page("malformed request object", authorize+"&request=x")
	page("foreign request object", authorize+"&request="+foreign)
	page("unreachable request_uri", authorize+"&request_uri=https%3A%2F%2F127.0.0.1%3A1%2Fx")
	page("unknown pushed request", "client_id=app&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aguess")
	page("no login", authorize+"&prompt=none")
	page("malformed hint", authorize+"&id_token_hint=x")
	page("foreign hint", authorize+"&id_token_hint="+foreign)
	add("authorize callback: unknown request", "GET", "/connect/authorize/callback?authzId=guess", nil, "")
	add("authorize callback: login skipped", "GET", "/connect/authorize/callback?"+authorize+"&prompt=login&suppressed_prompt=login", nil, "")

	add("logout: no parameters", "GET", "/connect/endsession", nil, "")
	add("logout: malformed hint", "GET", "/connect/endsession?id_token_hint=x", nil, "")
	add("logout: foreign hint", "GET", "/connect/endsession?id_token_hint="+foreign, nil, "")
	add("logout: long ui_locales", "GET", "/connect/endsession?ui_locales="+strings.Repeat("a", 200), nil, "")
	parameters, _ := url.ParseQuery(authorize)
	for name, value := range map[string]string{"not base64": "garbage", "not a message": base64.StdEncoding.EncodeToString([]byte("made up"))} {
		cookie := "*messages.ConsentResponse." + storage.ConsentMessageKey("", parameters) + "=" + value
		add("authorize callback: consent cookie, "+name, "GET", "/connect/authorize/callback?"+authorize, http.Header{"Cookie": {cookie}}, "")
	}

	add("logout callback: no id", "GET", "/connect/endsession/callback", nil, "")
	add("logout callback: made up id", "GET", "/connect/endsession/callback?endSessionId=guess", nil, "")
	add("logout callback: made up message", "GET", "/connect/endsession/callback?endSessionId="+encode([]byte("guess")), nil, "")

	add("logout callback: made up ciphertext", "GET", "/connect/endsession/callback?endSessionId="+encode([]byte("made up")[:6]), nil, "")
	for _, path := range []string{"token", "introspect", "revocation", "deviceauthorization", "ciba", "pushedauthorization"} {
		add(path+": malformed form", "POST", "/connect/"+path, nil, "client_id=%zz")
	}

	ciba := func(name, form string) { add("ciba: "+name, "POST", "/connect/ciba", nil, form) }
	ciba("no hint", "client_id=app&scope=openid")
	ciba("login_hint", "client_id=app&scope=openid&login_hint=alice")
	ciba("foreign hint", "client_id=app&scope=openid&id_token_hint="+foreign)
	ciba("unknown client", "client_id=nobody&scope=openid&login_hint=alice")
	add("pushed request: invalid", "POST", "/connect/pushedauthorization", nil, "client_id=app&response_type=code")
	add("pushed request: invalid proof", "POST", "/connect/pushedauthorization", http.Header{"Dpop": {"x"}}, authorize)
	return requests
}

// Whoever has no credential must not be able to fill the log with records an
// operator is alerted by.
func TestAnonymousRequestsLogNoFault(t *testing.T) {
	log := &recordedLog{}
	var root *di.Root
	h := tokenServer(t, func(s *setup) {
		root = s.root
		s.config.SetLogger(slog.New(log))
		s.config.AllowInMemoryReplayRegistryFallback()
		s.config.EnableDPoP(dpop.Options{})
		s.config.EnablePrivateKeyJwt(clientassertion.Options{})
		s.config.SetPushedAuthorizationRequestStore(storage_memory.NewMemoryPushedAuthorizationRequestStore())
		s.config.SetPushedAuthorizationDataProtectionProvider(reversible{})
		s.config.EnablePushedAuthorizationRequests(pushedauth.Options{})
		s.options.Endpoints.EnableJwtRequestUri = true
		s.config.SetIdentityScopes([]*models.IdentityResource{models.IdentityResourcesOpenId(), models.IdentityResourcesProfile()})
		var scopes []*models.ApiScope
		for _, name := range []string{"api.read", "hidden"} {
			scope := models.NewApiScope()
			scope.Name = name
			scopes = append(scopes, scope)
		}
		s.config.SetApiScopes(scopes)
		s.resource.ApiSecrets = s.client.ClientSecrets
		s.resource.Scopes = []string{"api.read", "hidden"}
		closed := models.NewApiResource()
		closed.Name, closed.Enabled, closed.ApiSecrets = "closed", false, s.client.ClientSecrets
		s.more = append(s.more, closed)

		named := func(id string, grants ...string) *models.Client {
			c := models.NewClient()
			c.ClientId, c.ClientSecrets, c.RedirectUris = id, s.client.ClientSecrets, []string{"https://app.example/cb"}
			c.AllowedScopes, c.AllowOfflineAccess = []string{"openid", "profile", "api.read"}, true
			if err := c.SetAllowedGrantTypes(grants); err != nil {
				t.Fatal(err)
			}
			return c
		}
		app := named("app", "authorization_code", "client_credentials", "password", wicket.GrantTypeDeviceCode, wicket.GrantTypeBackchannelAuthentication)
		little := named("little", "authorization_code")
		_ = little.SetAllowedGrantTypes([]string{"urn:example:grant"})
		app.RequireClientSecret, little.RequireClientSecret = false, false
		signer := named("signer", "client_credentials")
		signer.TokenEndpointAuthMethod = wicket.EndpointAuthenticationMethodsPrivateKeyJwt
		signer.Jwks = `{"keys":[{"kty":"RSA","kid":"other","e":"AQAB","n":"` + base64.RawURLEncoding.EncodeToString(append([]byte{0x80}, make([]byte, 255)...)) + `"}]}`
		signer.ClientSecrets = nil
		s.config.SetClients([]*models.Client{app, little, named("web", "client_credentials"), signer})
	})
	requests := anonymousRequests()
	if len(requests) < 103 {
		t.Errorf("%d requests, want at least 103", len(requests))
	}
	send := func(request anonymousRequest) int {
		r := httptest.NewRequest(request.method, "https://issuer.example"+request.path, strings.NewReader(request.form))
		for name, values := range request.header {
			r.Header[name] = values
		}
		if request.method == http.MethodPost {
			r.Header.Set("Content-Type", request.contentType)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// What the server has to say about its configuration it says once, some of
	// it at the first use.
	for _, request := range requests {
		send(request)
	}
	log.take()
	for _, request := range requests {
		if code := send(request); code >= 500 {
			t.Errorf("%s: status %d", request.name, code)
		}
		if loud := atLeast(log.take(), slog.LevelWarn); len(loud) > 0 {
			t.Errorf("%s: %v", request.name, loud)
		}
	}

	for _, address := range []string{
		"/connect/authorize/callback?client_id=nobody",
		"/connect/authorize/callback?client_id=app&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fother.example",
		"/connect/authorize/callback?authzId=guess",
	} {
		inScope(t, root, func(interaction services.InteractionService) error {
			if found, _ := interaction.GetAuthorizationContext(context.Background(), address); found != nil {
				t.Errorf("%s is accepted", address)
			}
			return nil
		})
		if loud := atLeast(log.take(), slog.LevelWarn); len(loud) > 0 {
			t.Errorf("return address %s: %v", address, loud)
		}
	}
}
