// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package core_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/gonewx/wicket/auth/facebook"
	"github.com/gonewx/wicket/auth/google"
	oauthcore "github.com/gonewx/wicket/auth/oauth/core"
)

// TestOptionsHideTheClientSecret prints the options, and what holds them, in
// every way that shows the fields of a struct.
func TestOptionsHideTheClientSecret(t *testing.T) {
	t.Parallel()
	const secret = "a-client-secret"
	set := func(o interface {
		SetClientId(string)
		SetClientSecret(string)
		SetCallbackPath(string)
		SetTokenEndpoint(string)
	}) {
		o.SetClientId("the-client")
		o.SetClientSecret(secret)
		o.SetCallbackPath("/signin")
		o.SetTokenEndpoint("https://provider.example/token?key=" + secret)
	}
	plain, g, fb := oauthcore.NewOptions(), google.NewOptions(), facebook.NewOptions()
	set(plain)
	set(g)
	set(fb)

	values := map[string]any{
		"oauth": plain, "oauth value": *plain, "google": g, "google value": *g, "facebook": fb, "facebook value": *fb,
		"slice": []any{g}, "field": struct{ O *oauthcore.Options }{plain},
	}
	for name, value := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			shown := map[string]string{}
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				shown[verb] = fmt.Sprintf(verb, value)
			}
			var text, encodedLog bytes.Buffer
			slog.New(slog.NewTextHandler(&text, nil)).Info("options", "value", value)
			slog.New(slog.NewJSONHandler(&encodedLog, nil)).Info("options", "value", value)
			shown["slog text"], shown["slog JSON"] = text.String(), encodedLog.String()
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			shown["JSON"] = string(encoded)

			for how, output := range shown {
				if strings.Contains(output, secret) || strings.Contains(output, fmt.Sprintf("%x", secret)) {
					t.Errorf("%s shows the client secret: %s", how, output)
				}
			}
			for _, want := range []string{"the-client", "[redacted]", "/signin"} {
				if !strings.Contains(shown["JSON"], want) || !strings.Contains(shown["slog text"], want) {
					t.Errorf("%q is missing in %s and %s", want, shown["JSON"], shown["slog text"])
				}
			}
		})
	}

	if got := fmt.Sprint(oauthcore.Options{}); strings.Contains(got, "redacted") {
		t.Errorf("options without a secret are shown as %s", got)
	}
	var none *oauthcore.Options
	_ = fmt.Sprint(none)
}
