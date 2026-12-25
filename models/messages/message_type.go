// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package messages

import "encoding/json"

// LogoutHintSessionParameter is the key of LogoutMessage.Parameters that
// holds the session identifier of the id_token_hint a logout request came
// with. It is empty when the hint should name a session but does not. The end
// session endpoint removes a request parameter of this name, and the logout
// context does not show the key to the host.
const LogoutHintSessionParameter = "id_token_hint_sid"

// The values of the MessageType field, which keeps the handle of one kind of
// message from being read as another kind.
const (
	logoutMessageType = "logout"
	errorMessageType  = "error"
)

type (
	logoutMessageFields LogoutMessage
	errorMessageFields  ErrorMessage
)

// MarshalJSON writes the message with its MessageType field.
//
// A struct that embeds LogoutMessage takes this method over and loses its own
// fields when it is written as JSON: hold the message in a named field.
func (m LogoutMessage) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MessageType string
		logoutMessageFields
	}{logoutMessageType, logoutMessageFields(m)})
}

// UnmarshalJSON reads what MarshalJSON wrote. JSON of another message type,
// or without a type, gives an empty message and no error.
func (m *LogoutMessage) UnmarshalJSON(data []byte) error {
	var fields logoutMessageFields
	if hasMessageType(data, logoutMessageType) {
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
	}
	*m = LogoutMessage(fields)
	return nil
}

// MarshalJSON writes the message with its MessageType field.
//
// A struct that embeds ErrorMessage takes this method over and loses its own
// fields when it is written as JSON: hold the message in a named field.
func (m ErrorMessage) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MessageType string
		errorMessageFields
	}{errorMessageType, errorMessageFields(m)})
}

// UnmarshalJSON reads what MarshalJSON wrote. JSON of another message type,
// or without a type, gives an empty message and no error.
func (m *ErrorMessage) UnmarshalJSON(data []byte) error {
	var fields errorMessageFields
	if hasMessageType(data, errorMessageType) {
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
	}
	*m = ErrorMessage(fields)
	return nil
}

// hasMessageType reports whether the JSON object data is of type want. The
// type is read on its own, since the fields of another message may not fit.
func hasMessageType(data []byte, want string) bool {
	var form struct{ MessageType string }
	return json.Unmarshal(data, &form) == nil && form.MessageType == want
}
