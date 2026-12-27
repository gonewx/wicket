// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package di

import (
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/gonewx/godi"
	"github.com/gonewx/wicket/validators"
	validators_impl "github.com/gonewx/wicket/validators/impl"
)

// tokenValidatorLayers are the types tokenValidatorFromProvider assembles, the
// outermost first.
var tokenValidatorLayers = []reflect.Type{
	reflect.TypeFor[unavailableTokenValidator](),
	reflect.TypeFor[*validators_impl.TokenValidator](),
}

// layersOf follows the embedded TokenValidator of every layer of validator.
func layersOf(validator validators.TokenValidator) (layers []reflect.Type, innermost validators.TokenValidator) {
	for {
		layers = append(layers, reflect.TypeOf(validator))
		layer := reflect.Indirect(reflect.ValueOf(validator)).FieldByName("TokenValidator")
		if !layer.IsValid() {
			return layers, validator
		}
		validator = layer.Interface().(validators.TokenValidator)
	}
}

// A second replacement of the registration would silently drop the layers of
// the first, and a file name that sorts too early would drop them all.
func TestTokenValidatorKeepsItsLayers(t *testing.T) {
	root := accountCreationRoot(t, nil)
	scope := root.CreateScope().(*RootScope)
	defer func() { _ = scope.Close() }()
	for place, p := range map[string]interface {
		godi.Provider
		NewTokenValidator() validators.TokenValidator
	}{"root": root, "scope": scope} {
		registered := godi.GetServices[validators.TokenValidator](p)
		if len(registered) != 2 {
			t.Fatalf("%s: %d registrations of the token validator, want the core one and tokenValidatorFromProvider alone", place, len(registered))
		}
		for name, validator := range map[string]validators.TokenValidator{
			"GetRequired": godi.GetRequired[validators.TokenValidator](p), "NewTokenValidator": p.NewTokenValidator(), "the last registration": registered[1],
		} {
			layers, innermost := layersOf(validator)
			if !slices.Equal(layers, tokenValidatorLayers) {
				t.Errorf("%s: %s has the layers %v, want %v", place, name, layers, tokenValidatorLayers)
			}
			if got, want := configurationFingerprint(t, innermost), configurationFingerprint(t, registered[0]); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s is not built as the core registration builds it:\n%s\nwant\n%s", place, name, fmt.Sprint(got), fmt.Sprint(want))
			}
		}
	}
}
