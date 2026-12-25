// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package clientregistration

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// manyAttributes writes one relative name with count attributes.
func manyAttributes(count int) string {
	var written []string
	for number := range count {
		written = append(written, "1.2.3."+strconv.Itoa(number)+"=a")
	}
	return strings.Join(written, "+")
}

func TestRegistrationAcceptsSubjectNamesWithinTheLimits(t *testing.T) {
	t.Parallel()
	f := newFixture(t, fixtureOptions{features: allFeatures})
	for name, subject := range map[string]string{
		"8192 bytes":    "CN=" + strings.Repeat("a", 8189),
		"32 attributes": manyAttributes(32),
	} {
		r := f.register(t, `{"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"`+subject+`","grant_types":["client_credentials"]}`)
		if r.status != http.StatusCreated {
			t.Fatalf("%s: status = %d, body %s, want 201", name, r.status, r.raw)
		}
	}
}

func TestRegistrationRefusesAnUnreadableSubjectName(t *testing.T) {
	t.Parallel()
	body := func(subject string) string {
		return `{"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"` + subject + `","grant_types":["client_credentials"]}`
	}
	for name, subject := range map[string]string{
		"semicolon":                 "CN=app;O=Example",
		"slash form":                "/O=Example/CN=app",
		"unknown type":              "CN=app,S=Bavaria",
		"too long":                  "CN=" + strings.Repeat("a", 8190),
		"many attributes, too long": manyAttributes(60_000),
		"too many attributes":       manyAttributes(33),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, fixtureOptions{features: allFeatures})
			requireRefused := func(r result) {
				t.Helper()
				description, _ := r.field("error_description").(string)
				if r.status != http.StatusBadRequest || r.field("error") != "invalid_client_metadata" ||
					!strings.Contains(description, "is not an RFC 4514 distinguished name") {
					t.Fatalf("status = %d, body %s, want invalid_client_metadata naming the subject", r.status, r.raw)
				}
			}
			requireRefused(f.register(t, body(subject)))

			c := f.registerClient(t, body("CN=app,O=Example"))
			before := f.registration(t, c.clientId)
			update := strings.Replace(body(subject), "{", `{"client_id":"`+c.clientId+`",`, 1)
			requireRefused(f.update(t, c.clientId, bearer(c.token), update))
			requireUnchanged(t, f, before)
		})
	}
}
