// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/rand"
	"net/http"
	"sync"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
)

const cookieName = "quickstart"

// sessions keeps the signed-in users in memory under a random cookie value.
type sessions struct {
	mu   sync.Mutex
	byId map[string]*auth.Result
}

func newSessions() *sessions { return &sessions{byId: map[string]*auth.Result{}} }

// cookieHandler signs users in with a cookie. The server makes one per request.
type cookieHandler struct {
	sessions *sessions
	request  *http.Request
	response http.ResponseWriter
}

var (
	_ auth.SignInHandler  = (*cookieHandler)(nil)
	_ auth.SignOutHandler = (*cookieHandler)(nil)
)

func (h *cookieHandler) Initialize(request *http.Request, response http.ResponseWriter, _ *auth.Scheme) error {
	h.request, h.response = request, response
	return nil
}

func (h *cookieHandler) Authenticate() (*auth.Result, error) {
	cookie, err := h.request.Cookie(cookieName)
	if err != nil {
		return auth.NoResult(), nil
	}
	h.sessions.mu.Lock()
	defer h.sessions.mu.Unlock()
	if result := h.sessions.byId[cookie.Value]; result != nil {
		return result, nil
	}
	return auth.NoResult(), nil
}

func (h *cookieHandler) SignIn(user *claims.ClaimsPrincipal, properties *auth.Properties) error {
	id := rand.Text()
	h.sessions.mu.Lock()
	h.sessions.byId[id] = &auth.Result{Principal: user, Properties: properties}
	h.sessions.mu.Unlock()
	h.setCookie(id, 0)
	return nil
}

func (h *cookieHandler) SignOut(*auth.Properties) error {
	if cookie, err := h.request.Cookie(cookieName); err == nil {
		h.sessions.mu.Lock()
		delete(h.sessions.byId, cookie.Value)
		h.sessions.mu.Unlock()
	}
	h.setCookie("", -1)
	return nil
}

// setCookie writes the cookie. SameSite=Lax keeps other sites from posting to
// the pages in the user's name.
func (h *cookieHandler) setCookie(value string, maxAge int) {
	http.SetCookie(h.response, &http.Cookie{
		Name: cookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: h.request.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
}

func (h *cookieHandler) Challenge(*auth.Properties) error {
	h.response.WriteHeader(http.StatusUnauthorized)
	return nil
}

func (h *cookieHandler) Forbid(*auth.Properties) error {
	h.response.WriteHeader(http.StatusForbidden)
	return nil
}
