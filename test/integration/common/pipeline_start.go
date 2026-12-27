// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package common

import "testing"

// Start runs Initialize and releases what it made when t ends: first the
// server, then the root behind it. The back channel gets a transport of its own,
// since other tests close the idle connections of http.DefaultTransport.
func (p *WicketPipeline) Start(t testing.TB) {
	t.Helper()
	p.Initialize()
	p.BackChannelClient.Transport = p.TestServer.Client().Transport
	t.Cleanup(func() {
		p.TestServer.Close()
		if err := p.Root.Close(); err != nil {
			t.Errorf("close the root: %v", err)
		}
	})
}
