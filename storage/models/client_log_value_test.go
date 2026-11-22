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
	clientLogClientId          = "lvlog.client.log.value"
	clientLogClientName        = "Lvlog Client Log Value Name"
	clientLogSecret            = "lvlog-client-hashed-secret-sentinel"
	clientLogNotificationToken = "lvlog-client-notification-token-sentinel"
	clientLogPairwiseSalt      = "lvlog-client-pairwise-salt-sentinel"
	clientLogProperty          = "lvlog-client-property-sentinel"
)

func dropClientLogTime(groups []string, attr slog.Attr) slog.Attr {
	if len(groups) == 0 && attr.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return attr
}

// A client handed to slog renders its id, protocol type and enabled flag
// only, as a value and as a pointer; a typed-nil pointer neither crashes the
// logger nor leaks.
func TestClientLogValueRendersAllowlistOnly(t *testing.T) {
	t.Parallel()

	secret := NewSecret()
	secret.Value = clientLogSecret

	client := NewClient()
	client.ClientId = clientLogClientId
	client.ClientName = clientLogClientName
	client.ClientSecrets = []*Secret{secret}
	client.ClientNotificationToken = clientLogNotificationToken
	client.PairWiseSubjectSalt = clientLogPairwiseSalt
	client.Properties = map[string]string{"key": clientLogProperty}

	want := `{"level":"INFO","msg":"m","v":{"client_id":"` + clientLogClientId + `","protocol_type":"` + client.ProtocolType + `","enabled":true}}`

	for form, value := range map[string]any{"value": *client, "pointer": client, "typed-nil": (*Client)(nil)} {
		var out bytes.Buffer
		slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: dropClientLogTime})).Info("m", slog.Any("v", value))
		got := strings.TrimSpace(out.String())

		if form != "typed-nil" && got != want {
			t.Errorf("%s record = %s, want %s", form, got, want)
		}
		for _, sentinel := range []string{clientLogSecret, clientLogNotificationToken, clientLogPairwiseSalt, clientLogProperty, clientLogClientName} {
			if strings.Contains(got, sentinel) {
				t.Errorf("%s record carries %q: %s", form, sentinel, got)
			}
		}
	}
}
