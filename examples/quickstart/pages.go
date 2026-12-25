// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"html/template"
	"net/http"
	"time"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/models/messages"
	"github.com/gonewx/wicket/services"
	"github.com/gonewx/wicket/utils"
)

const (
	loginPath          = "/account/login"
	logoutPath         = "/account/logout"
	consentPath        = "/account/consent"
	errorPath          = "/account/error"
	returnUrlParameter = "returnUrl"
)

var pages = template.Must(template.New("").Parse(`
{{define "login"}}<!doctype html><title>Sign in</title><form method="post">
<p>{{.}}</p><input name="username" placeholder="alice"><input name="password" type="password" placeholder="alice"><button>Sign in</button></form>{{end}}
{{define "consent"}}<!doctype html><title>Consent</title><form method="post">
<p>{{.ClientId}} asks for:</p><ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>
<button name="answer" value="allow">Allow</button><button name="answer" value="deny">Deny</button></form>{{end}}
{{define "logout"}}<!doctype html><title>Sign out</title><form method="post"><button>Sign out</button></form>{{end}}
{{define "message"}}<!doctype html><title>wicket</title><p>{{.}}</p>{{end}}
`))

func render(w http.ResponseWriter, status int, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, page, data)
}

// returnUrl reads where to go after a page; only addresses on this host are
// accepted, anything else would be an open redirect.
func returnUrl(r *http.Request) string {
	if value := r.URL.Query().Get(returnUrlParameter); utils.IsLocalUrl(value) {
		return value
	}
	return "/"
}

func login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "login", "")
		return
	}
	if r.PostFormValue("username") != "alice" || r.PostFormValue("password") != "alice" {
		render(w, http.StatusUnauthorized, "login", "Wrong username or password.")
		return
	}
	// The password was checked just now, and here: a request that asks for a new
	// login or for a certain identity provider is refused without the two.
	now := time.Now()
	local := models.NewLocalUser(models.WithLocalUserSubjectId("alice"))
	local.AuthenticationTime = &now
	local.IdentityProvider = wicket.LocalIdentityProvider
	user, err := local.CreatePrincipal()
	if err != nil {
		http.Error(w, "sign-in failed", http.StatusInternalServerError)
		return
	}
	authentication := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context()))
	if err := authentication.SignIn(r, w, wicket.DefaultCookieAuthenticationScheme, user, auth.NewProperties()); err != nil {
		http.Error(w, "sign-in failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, returnUrl(r), http.StatusSeeOther)
}

// consent asks the user which client gets what.
func consent(w http.ResponseWriter, r *http.Request) {
	interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
	request, err := interaction.GetAuthorizationContext(r.Context(), returnUrl(r))
	if err != nil || request == nil || request.ValidatedResources == nil {
		http.Error(w, "no authorization request", http.StatusBadRequest)
		return
	}
	scopes := request.ValidatedResources.RawScopeValues()
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "consent", map[string]any{"ClientId": request.Client.ClientId, "Scopes": scopes})
		return
	}
	if r.PostFormValue("answer") == "allow" {
		err = interaction.GrantConsent(r.Context(), request, &messages.ConsentResponse{ScopesValuesConsented: scopes}, "")
	} else {
		err = interaction.DenyAuthorization(r.Context(), request, "")
	}
	if err != nil {
		http.Error(w, "consent failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, returnUrl(r), http.StatusSeeOther)
}

func logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "logout", nil)
		return
	}
	authentication := godi.GetRequired[auth.Service](hosting.ScopeFrom(r.Context()))
	if err := authentication.SignOut(r, w, "", auth.NewProperties()); err != nil {
		http.Error(w, "sign-out failed", http.StatusInternalServerError)
		return
	}
	render(w, http.StatusOK, "message", "Signed out.")
}

func showError(w http.ResponseWriter, r *http.Request) {
	interaction := godi.GetRequired[services.InteractionService](hosting.ScopeFrom(r.Context()))
	text := "Unknown error."
	if message, err := interaction.GetErrorContext(r.Context(), r.URL.Query().Get("errorId")); err == nil && message != nil {
		text = message.Error + " " + message.ErrorDescription
	}
	render(w, http.StatusBadRequest, "message", text)
}
