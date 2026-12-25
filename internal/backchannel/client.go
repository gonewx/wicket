// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package backchannel holds what the requests to external providers share.
package backchannel

import "net/http"

// NoRedirects returns a client that hands back a redirect as the response
// instead of following it. It is a shallow copy: the timeout, the transport
// and the cookie jar of client stay in force, its CheckRedirect is never
// called and client itself is not changed.
func NoRedirects(client *http.Client) *http.Client {
	guarded := *client
	guarded.Transport = noLocation{client.Transport}
	guarded.CheckRedirect = nil
	return &guarded
}

// noLocation removes the Location of a redirect before http.Client sees it.
// Without it http.Client returns the response as it is; a Location it cannot
// parse would otherwise end up in the text of its error.
type noLocation struct{ next http.RoundTripper }

func (t noLocation) RoundTrip(request *http.Request) (*http.Response, error) {
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	response, err := next.RoundTrip(request)
	if err != nil || response == nil || response.StatusCode < 300 || response.StatusCode > 399 {
		return response, err
	}
	// The transport may hand out the same response again: change a copy.
	stripped := *response
	stripped.Header = response.Header.Clone()
	stripped.Header.Del("Location")
	return &stripped, nil
}
