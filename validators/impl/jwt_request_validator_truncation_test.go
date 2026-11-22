// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	claimspkg "github.com/gonewx/wicket/claims"
	validators_contexts "github.com/gonewx/wicket/validators/contexts"
)

// fractionalSeconds renders a NumericDate with a sub-second fraction, which
// jwt.NewBuilder cannot produce.
type fractionalSeconds string

func (f fractionalSeconds) MarshalJSON() ([]byte, error) { return []byte(f), nil }

func atHalfSecond(sec int64) fractionalSeconds {
	return fractionalSeconds(fmt.Sprintf("%d.5", sec))
}

// signedTruncationRequestObject hand-builds a request object whose nbf/exp
// are written with a ".5" fraction at the given offsets from the current
// truncated second, and signs it with HS256 under the client's symmetric key.
// Under jwx's default parse precision of 0 the fractions are dropped at parse,
// so validation sees whole seconds: these cases pin whole-second boundary
// behaviour. When sub is non-empty it is added as the "sub" claim; otherwise
// every processed claim falls back to the default issuer.
func signedTruncationRequestObject(t *testing.T, symmetric []byte, nbfOffset, expOffset int64, sub string) string {
	t.Helper()
	now := time.Now().Truncate(time.Second).Unix()
	claims := map[string]any{
		"iss":       requestObjectTestClient,
		"aud":       requestObjectTestIssuer,
		"nbf":       atHalfSecond(now + nbfOffset),
		"exp":       atHalfSecond(now + expOffset),
		"client_id": requestObjectTestClient,
		"scope":     "openid",
	}
	if sub != "" {
		claims["sub"] = sub
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import(symmetric)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, "sym")
	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), key))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func TestJwtRequestValidatorTruncationBoundaries(t *testing.T) {
	keys := newRequestObjectKeys(t, false)
	validator := newInnerRequestObjectValidator()

	cases := []struct {
		name      string
		nbfOffset int64
		expOffset int64
		sub       string
		wantErr   bool
		// wantIssuer is the issuer every processed claim must carry.
		wantIssuer string
	}{
		{"exp still ahead", -3, 3, "", false, claimspkg.DefaultIssuer},
		{"expired", -10, -2, "", true, ""},
		{"not yet valid", 3, 60, "", true, ""},
		// nbf is the current truncated second: validation runs in that
		// second or a later one, so now >= nbf holds on either side of a tick.
		{"nbf at current second", 0, 60, "", false, claimspkg.DefaultIssuer},
		// exp is the current truncated second: validation runs in that second
		// or a later one, so now < exp never holds on either side of a tick.
		{"exp at current second", -10, 0, "", true, ""},
		{"issuer from sub", -3, 60, "alice", false, "alice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := signedTruncationRequestObject(t, keys.symmetric, tc.nbfOffset, tc.expOffset, tc.sub)
			result, err := validator.Validate(&validators_contexts.JwtRequestValidationContext{
				Client:         keys.client(),
				JwtTokenString: token,
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate = %+v, nil; want an error", result)
				}
				return
			}
			if err != nil || result == nil {
				t.Fatalf("Validate = %v, %v; want acceptance", result, err)
			}
			if len(result.Payload) == 0 {
				t.Fatal("Validate payload is empty; want processed claims")
			}
			for _, claim := range result.Payload {
				if claim.Issuer != tc.wantIssuer || claim.OriginalIssuer != tc.wantIssuer {
					t.Fatalf("claim %q issuer = %q/%q; want %q", claim.Type, claim.Issuer, claim.OriginalIssuer, tc.wantIssuer)
				}
			}
		})
	}
}
