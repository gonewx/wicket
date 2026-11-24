// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package impl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/claims"
	storage_models "github.com/gonewx/wicket/storage/models"
	validators_models "github.com/gonewx/wicket/validators/models"
)

// absent marks a case whose response must not carry a cnf member.
type absent struct{}

func TestIntrospectionResponseNormalizesTheConfirmation(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		cnf  any
		want any
	}{
		"object":           {cnf: map[string]any{"jkt": "t"}, want: map[string]any{"jkt": "t"}},
		"empty object":     {cnf: map[string]any{}, want: map[string]any{}},
		"object text":      {cnf: `{"jkt":"t"}`, want: map[string]any{"jkt": "t"}},
		"array text":       {cnf: `["x"]`, want: absent{}},
		"broken text":      {cnf: `{"jkt":`, want: absent{}},
		"null text":        {cnf: `null`, want: absent{}},
		"plain string":     {cnf: "plain", want: absent{}},
		"scalar text":      {cnf: `1`, want: absent{}},
		"empty text":       {cnf: "", want: absent{}},
		"bytes object":     {cnf: []byte(`{"jkt":"t"}`), want: map[string]any{"jkt": "t"}},
		"raw object":       {cnf: json.RawMessage(`{"jkt":"t"}`), want: map[string]any{"jkt": "t"}},
		"bytes broken":     {cnf: []byte(`{"jkt":`), want: absent{}},
		"raw broken":       {cnf: json.RawMessage(`{"jkt":`), want: absent{}},
		"bytes null":       {cnf: []byte(`null`), want: absent{}},
		"raw null":         {cnf: json.RawMessage(`null`), want: absent{}},
		"bytes array":      {cnf: []byte(`["x"]`), want: absent{}},
		"raw array":        {cnf: json.RawMessage(`["x"]`), want: absent{}},
		"bytes scalar":     {cnf: []byte(`1`), want: absent{}},
		"raw scalar":       {cnf: json.RawMessage(`1`), want: absent{}},
		"bytes empty":      {cnf: []byte{}, want: absent{}},
		"raw empty":        {cnf: json.RawMessage{}, want: absent{}},
		"bytes nil":        {cnf: []byte(nil), want: absent{}},
		"raw nil":          {cnf: json.RawMessage(nil), want: absent{}},
		"nil":              {cnf: nil, want: absent{}},
		"array":            {cnf: []any{"x"}, want: absent{}},
		"number":           {cnf: float64(1), want: absent{}},
		"bool":             {cnf: true, want: absent{}},
		"nil map":          {cnf: map[string]any(nil), want: absent{}},
		"string map":       {cnf: map[string]string{"jkt": "t"}, want: map[string]any{"jkt": "t"}},
		"empty string map": {cnf: map[string]string{}, want: map[string]any{}},
		"nil string map":   {cnf: map[string]string(nil), want: absent{}},
		"no confirmation":  {cnf: nil, want: absent{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &bytes.Buffer{}
			generator := NewIntrospectionResponseGenerator(slog.New(slog.NewJSONHandler(logs, nil)))
			claimList := []*claims.Claim{
				claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesSubject), claims.WithClaimValue("bob")),
				claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesScope), claims.WithClaimValue("api")),
			}
			if name != "no confirmation" {
				claimList = append(claimList,
					claims.NewClaim(claims.WithClaimType(wicket.JwtClaimTypesConfirmation), claims.WithClaimValue(tc.cnf)))
			}
			result := &validators_models.IntrospectionRequestValidationResult{
				IsActive: true,
				Api:      &storage_models.ApiResource{Scopes: []string{"api"}},
				Claims:   claimList,
			}
			response := generator.Handle(context.Background(), result)
			if _, err := json.Marshal(response); err != nil {
				t.Fatalf("json.Marshal(response) = %v", err)
			}
			if response["active"] != true {
				t.Fatalf("active = %v, want true", response["active"])
			}
			if response[wicket.JwtClaimTypesSubject] != "bob" || response["scope"] != "api" {
				t.Fatalf("response = %v, want sub bob and scope api", response)
			}
			records := logRecords(t, logs.String())
			got, present := response[wicket.JwtClaimTypesConfirmation]
			if _, drop := tc.want.(absent); drop {
				if present {
					t.Fatalf("cnf = %#v, want no cnf member", got)
				}
				if name == "no confirmation" {
					requireNoWarning(t, records)
					return
				}
				requireOneDropWarning(t, records, fmt.Sprintf("%T", tc.cnf))
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("cnf = %#v, want %#v", got, tc.want)
			}
			requireNoWarning(t, records)
		})
	}
}

// logRecords decodes the JSON log lines the generator wrote.
func logRecords(t *testing.T, output string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

func warnings(records []map[string]any) []map[string]any {
	var found []map[string]any
	for _, record := range records {
		if record[slog.LevelKey] == slog.LevelWarn.String() {
			found = append(found, record)
		}
	}
	return found
}

func requireNoWarning(t *testing.T, records []map[string]any) {
	t.Helper()
	if found := warnings(records); len(found) != 0 {
		t.Fatalf("warnings = %v, want none", found)
	}
}

// requireOneDropWarning requires exactly one Warn carrying only the fixed
// message and the Go type name: neither the cnf value nor a decode error.
func requireOneDropWarning(t *testing.T, records []map[string]any, typeName string) {
	t.Helper()
	found := warnings(records)
	if len(found) != 1 {
		t.Fatalf("warnings = %v, want exactly one", found)
	}
	want := map[string]any{
		slog.LevelKey:   slog.LevelWarn.String(),
		slog.MessageKey: "Introspection response omits a cnf claim that is not a JSON object",
		"type":          typeName,
	}
	record := found[0]
	delete(record, slog.TimeKey)
	if !reflect.DeepEqual(record, want) {
		t.Fatalf("warning = %v, want %v", record, want)
	}
}
