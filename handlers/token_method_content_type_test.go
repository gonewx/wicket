// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	config_options "github.com/gonewx/wicket/config/options"
)

// methodContentTypeSubject builds one token or CIBA handler over fresh
// counting doubles, holding the given options (nil for the deprecated
// constructors that hold none).
type methodContentTypeSubject struct {
	name      string
	target    string
	validBody string
	toggle    func(endpoints *config_options.EndpointsOptions, on bool)
	build     func(options *config_options.WicketOptions, withOptions bool) *switchSubject
}

func methodContentTypeSubjects() []methodContentTypeSubject {
	return []methodContentTypeSubject{
		{
			name:      "token",
			target:    "https://wicket.test/connect/token",
			validBody: "grant_type=client_credentials&" + switchTestCredentials,
			toggle:    switchToggles["EnableTokenEndpoint"],
			build: func(options *config_options.WicketOptions, withOptions bool) *switchSubject {
				counter := &switchCallCounter{}
				clientValidator := &switchClientValidator{counter: counter}
				requestValidator := &switchTokenRequestValidator{counter: counter}
				generator := &switchTokenResponseGenerator{counter: counter}
				if !withOptions {
					handler := NewTokenHandler(clientValidator, requestValidator, generator, quietLogger())
					return &switchSubject{process: handler.Process, counter: counter}
				}
				handler := NewTokenHandlerWithOptions(clientValidator, requestValidator, generator, options, quietLogger())
				return &switchSubject{process: handler.Process, counter: counter}
			},
		},
		{
			name:      "backchannel authentication",
			target:    "https://wicket.test/connect/ciba",
			validBody: "scope=openid&login_hint=bob&" + switchTestCredentials,
			toggle:    switchToggles["EnableBackchannelAuthenticationEndpoint"],
			build: func(options *config_options.WicketOptions, withOptions bool) *switchSubject {
				counter := &switchCallCounter{}
				clientValidator := &switchClientValidator{counter: counter}
				requestValidator := &switchBackchannelRequestValidator{counter: counter}
				if !withOptions {
					handler := NewBackchannelAuthenticationHandler(clientValidator, requestValidator)
					return &switchSubject{process: handler.Process, counter: counter}
				}
				handler := NewBackchannelAuthenticationHandlerWithOptions(clientValidator, requestValidator, options)
				return &switchSubject{process: handler.Process, counter: counter}
			},
		},
	}
}

func TestTokenAndBackchannelRejectMethodAndContentTypeBeforeDependencies(t *testing.T) {
	t.Parallel()

	for _, subject := range methodContentTypeSubjects() {
		for _, withOptions := range []bool{true, false} {
			holder := "without options"
			if withOptions {
				holder = "with options"
			}
			cases := []struct {
				name        string
				method      string
				contentType string
				body        string
				wantStatus  int
				wantAllow   string
			}{
				{name: "GET", method: http.MethodGet, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
				{name: "GET with a form", method: http.MethodGet, contentType: switchTestFormType, body: subject.validBody, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
				{name: "PUT with a form", method: http.MethodPut, contentType: switchTestFormType, body: subject.validBody, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
				{name: "DELETE", method: http.MethodDelete, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
				{name: "POST JSON", method: http.MethodPost, contentType: switchTestJsonType, body: `{"grant_type":"client_credentials"}`, wantStatus: http.StatusUnsupportedMediaType},
				{name: "POST without content type", method: http.MethodPost, body: subject.validBody, wantStatus: http.StatusUnsupportedMediaType},
				{name: "POST text/plain", method: http.MethodPost, contentType: "text/plain", body: subject.validBody, wantStatus: http.StatusUnsupportedMediaType},
			}
			for _, tc := range cases {
				t.Run(subject.name+"/"+holder+"/"+tc.name, func(t *testing.T) {
					t.Parallel()

					built := subject.build(switchOptions(subject.toggle, true), withOptions)
					request := httptest.NewRequest(tc.method, subject.target, strings.NewReader(tc.body))
					if tc.contentType != "" {
						request.Header.Set("Content-Type", tc.contentType)
					}
					recorder := httptest.NewRecorder()
					if err := built.process(recorder, request); err != nil {
						t.Fatalf("Process error = %v, want nil", err)
					}
					if recorder.Code != tc.wantStatus {
						t.Fatalf("status = %d, want %d", recorder.Code, tc.wantStatus)
					}
					if got := recorder.Header().Get("Allow"); got != tc.wantAllow {
						t.Fatalf("Allow = %q, want %q", got, tc.wantAllow)
					}
					if recorder.Body.Len() != 0 {
						t.Fatalf("body = %q, want empty", recorder.Body.String())
					}
					if built.counter.calls != 0 {
						t.Fatalf("dependency calls = %d, want 0", built.counter.calls)
					}
					if request.Form != nil || request.PostForm != nil {
						t.Fatal("the handler parsed the request form before rejecting it")
					}
				})
			}
		}
	}
}

func TestTokenAndBackchannelSwitchedOffAnswerNotFoundForAnyMethod(t *testing.T) {
	t.Parallel()

	for _, subject := range methodContentTypeSubjects() {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost} {
			t.Run(subject.name+"/"+method, func(t *testing.T) {
				t.Parallel()

				built := subject.build(switchOptions(subject.toggle, false), true)
				request := httptest.NewRequest(method, subject.target, strings.NewReader(`{"a":1}`))
				request.Header.Set("Content-Type", switchTestJsonType)
				recorder := httptest.NewRecorder()
				if err := built.process(recorder, request); err != nil {
					t.Fatalf("Process error = %v, want nil", err)
				}
				if recorder.Code != http.StatusNotFound {
					t.Fatalf("status = %d, want 404", recorder.Code)
				}
				if got, present := recorder.Header()["Allow"]; present {
					t.Fatalf("Allow = %q, want no Allow header", got)
				}
				if built.counter.calls != 0 {
					t.Fatalf("dependency calls = %d, want 0", built.counter.calls)
				}
			})
		}
	}
}

func TestTokenAndBackchannelServeFormPosts(t *testing.T) {
	t.Parallel()

	for _, subject := range methodContentTypeSubjects() {
		for _, withOptions := range []bool{true, false} {
			for _, contentType := range []string{switchTestFormType, "application/x-www-form-urlencoded; charset=UTF-8", "Application/X-WWW-Form-Urlencoded"} {
				name := subject.name + "/" + contentType
				if !withOptions {
					name += "/without options"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					built := subject.build(switchOptions(subject.toggle, true), withOptions)
					request := httptest.NewRequest(http.MethodPost, subject.target, strings.NewReader(subject.validBody))
					request.Header.Set("Content-Type", contentType)
					recorder := httptest.NewRecorder()
					if err := built.process(recorder, request); err != nil {
						t.Fatalf("Process error = %v, want nil", err)
					}
					if recorder.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200 (body %q)", recorder.Code, recorder.Body.String())
					}
					if built.counter.calls == 0 {
						t.Fatal("dependency calls = 0, want the request to reach its dependencies")
					}
				})
			}
		}
	}
}

// TestBackchannelAuthenticationOptionsEnabledHasNoEffect pins that the
// deprecated BackchannelAuthentication.Enabled field changes nothing: a
// handler whose options hold Enabled=false serves exactly like one holding
// true.
func TestBackchannelAuthenticationOptionsEnabledHasNoEffect(t *testing.T) {
	t.Parallel()

	ciba := methodContentTypeSubjects()[1]
	for _, enabled := range []bool{true, false} {
		options := switchOptions(ciba.toggle, true)
		options.BackchannelAuthentication.Enabled = enabled
		built := ciba.build(options, true)
		request := httptest.NewRequest(http.MethodPost, ciba.target, strings.NewReader(ciba.validBody))
		request.Header.Set("Content-Type", switchTestFormType)
		recorder := httptest.NewRecorder()
		if err := built.process(recorder, request); err != nil {
			t.Fatalf("Enabled=%v: Process error = %v, want nil", enabled, err)
		}
		if recorder.Code != http.StatusOK {
			t.Fatalf("Enabled=%v: status = %d, want 200", enabled, recorder.Code)
		}
	}
}
