// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package signing

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/gonewx/wicket/tokens"
)

// source hands out a new credential each time it is asked.
type source struct {
	asked int
	// algorithms are those of the credentials, the last one for all further
	// ones; "" stands for a failure and "-" for an answer without a credential.
	algorithms []string
}

func (s *source) choose() (*tokens.SigningCredentials, error) {
	algorithm := s.algorithms[min(s.asked, len(s.algorithms)-1)]
	s.asked++
	switch algorithm {
	case "":
		return nil, errors.New("store unavailable")
	case "-":
		return nil, nil
	}
	return &tokens.SigningCredentials{Algorithm: algorithm, Kid: fmt.Sprint(s.asked)}, nil
}

func TestSelectKeepsTheChoicesOfARequest(t *testing.T) {
	t.Parallel()

	request := ForRequest(context.Background())
	type step struct {
		ctx     context.Context
		source  any
		allowed []string
		// want is the key id of the answer; empty means none.
		want string
	}
	for name, tc := range map[string]struct {
		algorithms []string
		steps      []step
	}{
		"the same list":                    {[]string{"RS256"}, []step{{want: "1"}, {want: "1"}, {allowed: []string{}, want: "1"}}},
		"another list":                     {[]string{"RS256", "ES384"}, []step{{want: "1"}, {allowed: []string{"ES384", "ES512"}, want: "2"}, {want: "1"}, {allowed: []string{"ES384", "ES512"}, want: "2"}}},
		"the algorithm chosen from a list": {[]string{"RS256"}, []step{{allowed: []string{"ES384", "RS256"}, want: "1"}, {allowed: []string{"RS256"}, want: "1"}}},
		"another algorithm":                {[]string{"RS256", "ES384"}, []step{{want: "1"}, {allowed: []string{"ES384"}, want: "2"}}},
		"another source":                   {[]string{"RS256"}, []step{{want: "1"}, {source: "other", want: "2"}, {source: "other", allowed: []string{"RS256"}, want: "2"}, {want: "1"}}},
		"a failure is not kept":            {[]string{"", "-", "RS256"}, []step{{}, {}, {want: "3"}, {want: "3"}}},
		"another request":                  {[]string{"RS256"}, []step{{want: "1"}, {ctx: ForRequest(request), want: "2"}, {want: "1"}}},
		"no request":                       {[]string{"RS256"}, []step{{ctx: context.Background(), want: "1"}, {ctx: context.Background(), want: "2"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &source{algorithms: tc.algorithms}
			own := ForRequest(context.Background())
			for i, step := range tc.steps {
				ctx := step.ctx
				if ctx == nil {
					ctx = own
				}
				credential, _ := Select(ctx, step.source, step.allowed, s.choose)
				got := ""
				if credential != nil {
					got = credential.Kid
				}
				if got != step.want {
					t.Errorf("answer %d is credential %q, want %q", i+1, got, step.want)
				}
			}
		})
	}
}

func TestSelectDoesNotKeepTheListOfTheCaller(t *testing.T) {
	t.Parallel()

	ctx, s := ForRequest(context.Background()), &source{algorithms: []string{"RS256"}}
	allowed := []string{"RS256", "PS256"}
	first, err := Select(ctx, s, allowed, s.choose)
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(allowed)
	allowed[0] = "changed"
	if again, err := Select(ctx, s, before, s.choose); err != nil || again != first {
		t.Errorf("selected %v, %v; want the first credential", again, err)
	}
}
