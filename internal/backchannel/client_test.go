// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannel

import (
	"net/http"
	"testing"
)

type fixedTransport struct{ response *http.Response }

func (t fixedTransport) RoundTrip(*http.Request) (*http.Response, error) { return t.response, nil }

// TestNoRedirectsKeepsOtherResponses checks that only a redirect loses its
// Location, and that the response the transport holds stays as it was.
func TestNoRedirectsKeepsOtherResponses(t *testing.T) {
	t.Parallel()

	for status, want := range map[int]string{
		http.StatusOK:                "/next",
		http.StatusCreated:           "/next",
		http.StatusMovedPermanently:  "",
		http.StatusPermanentRedirect: "",
		http.StatusBadRequest:        "/next",
	} {
		held := &http.Response{StatusCode: status, Header: http.Header{"Location": {"/next"}}, Body: http.NoBody}
		response, err := NoRedirects(&http.Client{Transport: fixedTransport{held}}).Get("http://provider.test/")
		if err != nil {
			t.Fatalf("%d: %v", status, err)
		}
		if response.StatusCode != status || response.Header.Get("Location") != want {
			t.Errorf("%d: got status %d and Location %q, want Location %q", status, response.StatusCode, response.Header.Get("Location"), want)
		}
		if held.Header.Get("Location") != "/next" {
			t.Errorf("%d: the response of the transport was changed", status)
		}
	}
}
