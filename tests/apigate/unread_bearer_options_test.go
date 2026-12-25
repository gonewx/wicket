// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package apigate

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	services_impl "github.com/gonewx/wicket/services/impl"
)

type fixedBearerOptions struct{ options *jwt.Options }

func (m fixedBearerOptions) CurrentValue() (*jwt.Options, error) { return m.options, nil }
func (m fixedBearerOptions) Get(string) (*jwt.Options, error)    { return m.options, nil }

// TestUnreadBearerOptionsAreReported sets each option of the JWT bearer handler
// registered as having no effect: the handler has to warn about it.
func TestUnreadBearerOptionsAreReported(t *testing.T) {
	checked := 0
	for entry := range readRegistry(t) {
		name, found := strings.CutPrefix(entry, "auth/jwt.Options.")
		if !found {
			continue
		}
		checked++
		t.Run(name, func(t *testing.T) {
			options := jwt.NewOptions()
			field := reflect.ValueOf(options).Elem().FieldByName(name)
			if !field.IsValid() {
				t.Fatalf("%s does not exist", entry)
			}
			setNonZero(t, field)

			logs := &bytes.Buffer{}
			handler := jwt.NewHandler(fixedBearerOptions{options}, slog.New(slog.NewTextHandler(logs, nil)), services_impl.SystemClock{})
			if err := handler.Initialize(httptest.NewRequest(http.MethodGet, "/", nil), httptest.NewRecorder(), auth.NewScheme(t.Name(), "handler")); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "options="+name) {
				t.Errorf("setting %s logs no warning naming it: %q", name, logs)
			}
		})
	}
	if checked == 0 {
		t.Skip("no option of the JWT bearer handler is registered")
	}
}

func setNonZero(t *testing.T, field reflect.Value) {
	t.Helper()
	switch field.Kind() {
	case reflect.Bool:
		field.SetBool(true)
	case reflect.String:
		field.SetString("value")
	case reflect.Int, reflect.Int64:
		field.SetInt(1)
	case reflect.Slice:
		field.Set(reflect.MakeSlice(field.Type(), 1, 1))
	case reflect.Pointer:
		field.Set(reflect.New(field.Type().Elem()))
	case reflect.Interface:
		value := reflect.ValueOf(http.DefaultTransport)
		if !value.Type().AssignableTo(field.Type()) {
			t.Fatalf("no value for a field of type %s; add one here", field.Type())
		}
		field.Set(value)
	default:
		t.Fatalf("no value for a field of type %s; add one here", field.Type())
	}
}
