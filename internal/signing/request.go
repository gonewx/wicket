// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Package signing holds the rules on signing algorithms that the endpoints
// share.
package signing

import (
	"context"
	"slices"
	"sync"

	"github.com/gonewx/wicket/tokens"
)

type requestKey struct{}

// choices are the credentials one request selected.
type choices struct {
	mu   sync.Mutex
	made []choice
}

type choice struct {
	source     any
	allowed    []string
	credential *tokens.SigningCredentials
}

// ForRequest returns a context whose users sign with the same credential each
// time they allow the same algorithms of one source, even when the credentials
// of the source change while the request runs. It must not outlive the request.
func ForRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKey{}, &choices{})
}

// Select returns the credential the request of ctx chose for allowed before
// from source, and otherwise what choose returns. source tells apart where
// credentials come from. It is compared with ==, so it must be comparable and
// should be a pointer to a value that has a size. A single allowed algorithm is
// also served by a credential chosen for a longer list. Failures are not kept.
// Without ForRequest it always calls choose.
func Select(ctx context.Context, source any, allowed []string, choose func() (*tokens.SigningCredentials, error)) (*tokens.SigningCredentials, error) {
	c, _ := ctx.Value(requestKey{}).(*choices)
	if c == nil {
		return choose()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, made := range c.made {
		if made.source == source && (slices.Equal(made.allowed, allowed) || len(allowed) == 1 && made.credential.Algorithm == allowed[0]) {
			return made.credential, nil
		}
	}
	credential, err := choose()
	if err == nil && credential != nil {
		c.made = append(c.made, choice{source: source, allowed: slices.Clone(allowed), credential: credential})
	}
	return credential, err
}
