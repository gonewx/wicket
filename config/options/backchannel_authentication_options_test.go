// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package options

import (
	"slices"
	"testing"
)

func TestEffectiveDeliveryModes(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ configured, want []string }{
		"default":     {NewBackchannelAuthenticationOptions().AllowedDeliveryModes, []string{"poll"}},
		"own order":   {[]string{"ping", "poll"}, []string{"ping", "poll"}},
		"repeated":    {[]string{"poll", "poll", "ping", "poll"}, []string{"poll", "ping"}},
		"unsupported": {[]string{"push", "ping", "Poll", ""}, []string{"ping"}},
		"push only":   {[]string{"push"}, nil},
		"none":        {nil, nil},
	} {
		options := &BackchannelAuthenticationOptions{AllowedDeliveryModes: tc.configured}
		configured := slices.Clone(tc.configured)
		if got := options.EffectiveDeliveryModes(); !slices.Equal(got, tc.want) {
			t.Errorf("%s: EffectiveDeliveryModes() = %v, want %v", name, got, tc.want)
		}
		if !slices.Equal(options.AllowedDeliveryModes, configured) {
			t.Errorf("%s: the configured list was modified: %v", name, options.AllowedDeliveryModes)
		}
	}
	if got := (*BackchannelAuthenticationOptions)(nil).EffectiveDeliveryModes(); len(got) != 0 {
		t.Errorf("nil options: %v, want none", got)
	}
}
