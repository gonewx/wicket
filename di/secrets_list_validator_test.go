// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di_test

import (
	"testing"

	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// Hosts may call these accessors: the test does not compile without them.
type secretsListValidators interface {
	NewSecretsListValidator() validators.SecretsListValidator
}

var (
	_ secretsListValidators = (*di.Root)(nil)
	_ secretsListValidators = (*di.RootScope)(nil)
)

func TestSecretsListValidatorAccessors(t *testing.T) {
	root, err := di.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	scope := root.CreateScope()
	t.Cleanup(func() { _ = scope.Close() })
	scoped, ok := scope.(secretsListValidators)
	if !ok {
		t.Fatalf("the scope is %T and has no accessor", scope)
	}
	for name, provider := range map[string]secretsListValidators{"root": root, "scope": scoped} {
		if validator, ok := provider.NewSecretsListValidator().(*validators_impl.SeparateSecretsValidator); !ok {
			t.Errorf("%s yields %T, want the validator the endpoints use", name, validator)
		}
	}
}
