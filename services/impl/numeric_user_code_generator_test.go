// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"strconv"
	"testing"
)

func TestNumericUserCodeGeneratorProducesNineDigitCodesInRange(t *testing.T) {
	g := NewNumericUserCodeGenerator()
	seen := make(map[string]struct{})
	for i := 0; i < 1000; i++ {
		code := g.Generate()
		if len(code) != 9 {
			t.Fatalf("user code %q: want 9 digits", code)
		}
		for _, r := range code {
			if r < '0' || r > '9' {
				t.Fatalf("user code %q: contains non-digit %q", code, r)
			}
		}
		n, err := strconv.ParseInt(code, 10, 64)
		if err != nil {
			t.Fatalf("user code %q: %v", code, err)
		}
		if n < 100000000 || n > 999999999 {
			t.Fatalf("user code %d out of range [100000000, 999999999]", n)
		}
		seen[code] = struct{}{}
	}
	// 1000 draws from a 9e8 space: a handful of duplicates at most.
	if len(seen) < 990 {
		t.Fatalf("only %d distinct codes out of 1000 draws", len(seen))
	}
}
