// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package dpop

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A token store adapter may hand the cnf claim back as the JSON text of the
// object; introspection returns it as the object all the same, and leaves out
// a string it cannot read as an object, still answering the rest of the
// response.
func TestIntrospectionReturnsAStoredConfirmationTextAsAnObject(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	want := map[string]any{"jkt": key.thumbprint()}

	t.Run("object", func(t *testing.T) {
		s.storeUserInfoReference("introspected-object", time.Now(), map[string]any{"jkt": key.thumbprint()})
		introspection := s.introspect("introspected-object")
		require.Equal(t, true, introspection["active"])
		require.Equal(t, want, introspection["cnf"])
	})
	t.Run("JSON text", func(t *testing.T) {
		s.storeUserInfoReference("introspected-text", time.Now(), `{"jkt":"`+key.thumbprint()+`"}`)
		introspection := s.introspect("introspected-text")
		require.Equal(t, true, introspection["active"])
		require.Equal(t, want, introspection["cnf"])
	})
	for name, text := range map[string]string{
		"array text":  `["x"]`,
		"broken text": `{"jkt":`,
		"null text":   `null`,
		"plain text":  "plain",
		"empty text":  "",
	} {
		t.Run(name, func(t *testing.T) {
			handle := "introspected-" + strings.ReplaceAll(name, " ", "-")
			s.storeUserInfoReference(handle, time.Now(), text)
			introspection := s.introspect(handle)
			require.Equal(t, true, introspection["active"])
			require.NotContains(t, introspection, "cnf")
		})
	}
}

// A token store adapter may hand the cnf claim back as raw JSON bytes;
// introspection returns bytes holding an object as that object and leaves
// out bytes it cannot read as one, still answering the rest of the response.
func TestIntrospectionReadsAStoredConfirmationFromRawJSONBytes(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	object := `{"jkt":"` + key.thumbprint() + `"}`
	want := map[string]any{"jkt": key.thumbprint()}

	for name, cnf := range map[string]any{
		"bytes":       []byte(object),
		"raw message": json.RawMessage(object),
	} {
		t.Run(name, func(t *testing.T) {
			handle := "introspected-binary-" + strings.ReplaceAll(name, " ", "-")
			s.storeUserInfoReference(handle, time.Now(), cnf)
			introspection := s.introspect(handle)
			require.Equal(t, true, introspection["active"])
			require.Equal(t, want, introspection["cnf"])
		})
	}
	for name, cnf := range map[string]any{
		"broken bytes":       []byte(`{"jkt":`),
		"broken raw message": json.RawMessage(`{"jkt":`),
	} {
		t.Run(name, func(t *testing.T) {
			handle := "introspected-" + strings.ReplaceAll(name, " ", "-")
			s.storeUserInfoReference(handle, time.Now(), cnf)
			introspection := s.introspect(handle)
			require.Equal(t, true, introspection["active"])
			require.NotContains(t, introspection, "cnf")
		})
	}
}

// A token store adapter may hand the cnf claim back as a map of strings;
// introspection returns a non-nil map as the object and leaves a nil one out,
// still answering the rest of the response.
func TestIntrospectionReadsAStoredConfirmationFromAStringMap(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)

	for name, cnf := range map[string]map[string]string{
		"members": {"jkt": key.thumbprint(), "x5t#S256": "certificate-thumbprint"},
		"empty":   {},
		"nil":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			handle := "introspected-string-map-" + name
			s.storeUserInfoReference(handle, time.Now(), cnf)
			introspection := s.introspect(handle)
			require.Equal(t, true, introspection["active"])
			if cnf == nil {
				require.NotContains(t, introspection, "cnf")
				return
			}
			want := map[string]any{}
			for member, value := range cnf {
				want[member] = value
			}
			require.Equal(t, want, introspection["cnf"])
		})
	}
}

// A token store adapter may hand the cnf claim back as raw JSON bytes or as
// a map of strings; the userinfo endpoint reads the binding from each.
func TestUserInfoAcceptsOtherConfirmationShapes(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	object := `{"jkt":"` + key.thumbprint() + `"}`
	cases := map[string]any{
		"raw message": json.RawMessage(object),
		"bytes":       []byte(object),
		"string map":  map[string]string{"jkt": key.thumbprint()},
	}
	for name, cnf := range cases {
		t.Run(name, func(t *testing.T) {
			handle := "shape-" + strings.ReplaceAll(name, " ", "-")
			s.storeUserInfoReference(handle, time.Now(), cnf)
			requireUserInfo(t, name, s.dpopCall(key, handle))
			requireChallenge(t, name+" bearer", s.userInfo(userInfoRequest{authorization: "Bearer " + handle}),
				http.StatusUnauthorized, challengeInvalidToken)
		})
	}
}

func TestUserInfoRejectsMalformedConfirmationShapes(t *testing.T) {
	s := newScene(t, sceneOptions{enable: true})
	key := newProofKey(t)
	cases := map[string]any{
		"broken bytes":         []byte(`{"jkt":`),
		"bytes of null":        []byte(`null`),
		"bytes of an array":    []byte(`["jkt"]`),
		"empty bytes":          []byte{},
		"broken raw message":   json.RawMessage(`{"jkt":`),
		"string map empty jkt": map[string]string{"jkt": ""},
		"struct":               struct{ Jkt string }{Jkt: key.thumbprint()},
	}
	for name, cnf := range cases {
		t.Run(name, func(t *testing.T) {
			handle := "malformed-shape-" + strings.ReplaceAll(name, " ", "-")
			s.storeUserInfoReference(handle, time.Now(), cnf)
			requireChallenge(t, name+" DPoP", s.dpopCall(key, handle), http.StatusUnauthorized, challengeInvalidToken)
			requireChallenge(t, name+" bearer", s.userInfo(userInfoRequest{authorization: "Bearer " + handle}),
				http.StatusUnauthorized, challengeInvalidToken)
		})
	}
}
