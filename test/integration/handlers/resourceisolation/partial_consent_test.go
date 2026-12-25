// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package resourceisolation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/pushedauth"
	storage_models "github.com/gonewx/wicket/storage/models"
)

func codeRequest(scope, resources, consent string) request {
	return request{client: codeClient, responseType: "code", scope: scope, resources: resources, consent: consent}
}

func TestPartialConsentKeepsGrantedResourcesRedeemable(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	online := codeRequest("openid a.read b.read", "A B", "openid a.read")
	offline := codeRequest("openid a.read b.read offline_access", "A B", "openid a.read offline_access")
	for name, tc := range map[string]struct {
		request  request
		resource string
		want     string
	}{
		"online, granted resource":  {online, "A", "A | a.read"},
		"online, no resource":       {online, "", "- | openid"},
		"offline, granted resource": {offline, "A", "A | a.read offline_access"},
		"offline, no resource":      {offline, "", "- | offline_access openid"},
	} {
		t.Run(name, func(t *testing.T) {
			got := f.granted(t, tc.request)
			require.Equal(t, tc.request.consent, got.Scope())
			tokens := f.redeemCode(t, codeClient, got.Code(), tc.resource)
			f.requireTokens(t, tc.want, tokens)
			if handle := tokens.get("refresh_token"); handle != "" {
				require.Equal(t, identifiers("A"), f.storedRefresh(t, handle).AuthorizedResourceGaps)
				f.requireTokens(t, "A | a.read offline_access", f.refreshWith(t, codeClient, handle, "A"))
			} else {
				require.Equal(t, online, tc.request)
			}
		})
	}
}

func TestPartialConsentRejectsDeniedResource(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	r := codeRequest("openid a.read b.read offline_access", "A B", "openid a.read offline_access")

	code := f.granted(t, r).Code()
	denied := f.redeemCode(t, codeClient, code, "B")
	requireInvalidTarget(t, denied)
	require.Equal(t, "Resource indicator does not match any resource gap in the original authorize request.", denied.get("error_description"))
	require.Equal(t, "invalid_grant", f.redeemCode(t, codeClient, code, "A").get("error"), "the code is spent")

	first := f.redeemCode(t, codeClient, f.granted(t, r).Code(), "A")
	refused := f.refreshWith(t, codeClient, first.get("refresh_token"), "B")
	requireInvalidTarget(t, refused)
	require.Equal(t, denied.get("error_description"), refused.get("error_description"))
}

func TestConsentWithoutAnyRequestedResource(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	for name, tc := range map[string]struct {
		request request
		want    string
		refresh bool
	}{
		"openid is left":                     {codeRequest("openid a.read b.read", "A B", "openid"), "- | openid", false},
		"openid and offline access are left": {codeRequest("openid a.read b.read offline_access", "A B", "openid offline_access"), "- | offline_access openid", true},
		"offline access is left":             {codeRequest("a.read offline_access", "A", "offline_access"), "- | offline_access", true},
		// The scope left over belongs to a resource that is not isolated.
		"scope of another resource is left": {codeRequest("openid a.read c.read offline_access", "A", "openid c.read offline_access"), "C | c.read offline_access openid", true},
	} {
		t.Run(name, func(t *testing.T) {
			tokens := f.redeemCode(t, codeClient, f.granted(t, tc.request).Code(), "")
			f.requireTokens(t, tc.want, tokens)
			requireInvalidTarget(t, f.redeemCode(t, codeClient, f.granted(t, tc.request).Code(), "A"))
			require.Equal(t, tc.refresh, tokens.get("refresh_token") != "")
			if tc.refresh {
				f.requireTokens(t, tc.want, f.refreshWith(t, codeClient, tokens.get("refresh_token"), ""))
				for _, name := range []string{"A", "C"} {
					requireInvalidTarget(t, f.refreshWith(t, codeClient, tokens.get("refresh_token"), name))
				}
			}
		})
	}
}

func TestSharedScopeKeepsEveryResourceThatCarriesIt(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	r := codeRequest("openid a.read b.read shared", "A B", "openid shared")
	f.requireTokens(t, "A | shared", f.redeemCode(t, codeClient, f.granted(t, r).Code(), "A"))
	f.requireTokens(t, "B | shared", f.redeemCode(t, codeClient, f.granted(t, r).Code(), "B"))
	f.requireTokens(t, "- | openid", f.redeemCode(t, codeClient, f.granted(t, r).Code(), ""))

	one := codeRequest("openid a.read shared", "A", "")
	got := f.granted(t, one)
	require.Equal(t, "openid a.read shared", got.Scope())
	f.requireTokens(t, "A | a.read shared", f.redeemCode(t, codeClient, got.Code(), "A"))
	requireInvalidTarget(t, f.redeemCode(t, codeClient, f.granted(t, one).Code(), "B"))
}

func TestDeniedResourceDoesNotOpenAnotherOne(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	got := f.granted(t, codeRequest("openid c.read d.read", "C", "openid d.read"))
	require.Equal(t, "openid", got.Scope())
	f.requireTokens(t, "- | openid", f.redeemCode(t, codeClient, got.Code(), ""))
}

func TestFullAndRememberedConsentKeepResources(t *testing.T) {
	t.Parallel()

	f := standardScene(t)
	const scope = "openid a.read b.read offline_access"
	check := func(code string) {
		t.Helper()
		tokens := f.redeemCode(t, codeClient, code, "A")
		f.requireTokens(t, "A | a.read offline_access", tokens)
		require.Equal(t, identifiers("B A"), f.storedRefresh(t, tokens.get("refresh_token")).AuthorizedResourceGaps)
		f.requireTokens(t, "B | b.read offline_access", f.refreshWith(t, codeClient, tokens.get("refresh_token"), "B"))
	}
	check(f.granted(t, codeRequest(scope, "B A", "")).Code())

	check(f.granted(t, codeRequest(scope, "B A", scope)).Code())

	// Consent to offline_access is asked for every time.
	remembered := codeRequest("openid a.read b.read", "B A", "openid a.read b.read")
	remembered.remember = true
	for _, asked := range []bool{true, false, false} {
		f.ConsentWasCalled = false
		code := f.granted(t, remembered).Code()
		require.Equal(t, asked, f.ConsentWasCalled)
		name := map[bool]string{true: "A", false: "B"}[asked]
		f.requireTokens(t, name+" | "+strings.ToLower(name)+".read", f.redeemCode(t, codeClient, code, name))
	}
}

// signedRequest is a request object with the parameters of r, whose resources
// travel as an array.
func signedRequest(t *testing.T, key *ecdsa.PrivateKey, audience string, r request) string {
	t.Helper()
	token := jwt.New()
	require.NoError(t, token.Set("iss", r.client))
	require.NoError(t, token.Set("aud", audience))
	require.NoError(t, token.Set("exp", time.Now().Add(time.Hour).Unix()))
	for name, values := range r.parameters() {
		if name == "resource" {
			require.NoError(t, token.Set(name, values))
			continue
		}
		require.NoError(t, token.Set(name, values[0]))
	}
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, "key-1"))
	require.NoError(t, headers.Set(jws.TypeKey, string(wicket.JwtTypesAuthorizationRequest)))
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

// push pushes the parameters of r and returns those of the front channel.
func (f *scene) push(t *testing.T, r request) url.Values {
	t.Helper()
	form := r.parameters()
	form.Del("client_id")
	pushed := f.post(t, "/"+wicket.ProtocolRoutePathsPushedAuthorization, r.client, form)
	require.Equal(t, http.StatusCreated, pushed.status, pushed.body)
	return url.Values{"client_id": {r.client}, "request_uri": {pushed.get("request_uri")}}
}

func TestPartialConsentThroughPushedAndSignedRequests(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := jwk.Import(key.Public())
	require.NoError(t, err)
	require.NoError(t, public.Set(jwk.KeyIDKey, "key-1"))
	raw, err := json.Marshal(public)
	require.NoError(t, err)
	f := newScene(t, standardResources, func(f *scene) {
		f.EnablePushedAuthorization(pushedauth.Options{})
		s := storage_models.NewSecret()
		s.Type = wicket.SecretTypesJsonWebKey
		s.Value = string(raw)
		f.client(codeClient).ClientSecrets = append(f.client(codeClient).ClientSecrets, s)
	})
	r := codeRequest("openid a.read b.read offline_access", "A B", "openid a.read offline_access")
	for name, parameters := range map[string]func() url.Values{
		"pushed": func() url.Values { return f.push(t, r) },
		"signed": func() url.Values {
			return url.Values{"client_id": {r.client}, "response_type": {r.responseType}, "scope": {r.scope}, "request": {signedRequest(t, key, f.TestServer.URL, r)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := f.browse(t, r, parameters())
			require.NotEmpty(t, got.Code(), "%s %+v", got.location, got.errorPage)
			f.requireTokens(t, "A | a.read offline_access", f.redeemCode(t, codeClient, got.Code(), "A"))
			requireInvalidTarget(t, f.redeemCode(t, codeClient, f.browse(t, r, parameters()).Code(), "B"))
		})
	}
}
