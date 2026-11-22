// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package models

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

const (
	parsedSecretLogId         = "lvlog.parsed.secret.client"
	parsedSecretLogType       = "lvlog-parsed-secret-type"
	parsedSecretLogCredential = "lvlog-parsed-secret-credential-sentinel"
	parsedSecretLogProperty   = "lvlog-parsed-secret-property-sentinel"
)

func dropParsedSecretLogTime(groups []string, attr slog.Attr) slog.Attr {
	if len(groups) == 0 && attr.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return attr
}

// A parsed secret handed to slog renders its id and type only, as a value
// and as a pointer; a typed-nil pointer neither crashes the logger nor leaks.
func TestParsedSecretLogValueRendersIdAndTypeOnly(t *testing.T) {
	t.Parallel()

	secret := ParsedSecret{
		Id:         parsedSecretLogId,
		Credential: parsedSecretLogCredential,
		Type:       parsedSecretLogType,
		Properties: map[string]string{"key": parsedSecretLogProperty},
	}
	want := `{"level":"INFO","msg":"m","v":{"id":"` + parsedSecretLogId + `","type":"` + parsedSecretLogType + `"}}`

	for form, value := range map[string]any{"value": secret, "pointer": &secret, "typed-nil": (*ParsedSecret)(nil)} {
		var out bytes.Buffer
		slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: dropParsedSecretLogTime})).Info("m", slog.Any("v", value))
		got := strings.TrimSpace(out.String())

		if form != "typed-nil" && got != want {
			t.Errorf("%s record = %s, want %s", form, got, want)
		}
		for _, sentinel := range []string{parsedSecretLogCredential, parsedSecretLogProperty} {
			if strings.Contains(got, sentinel) {
				t.Errorf("%s record carries %q: %s", form, sentinel, got)
			}
		}
	}
}
