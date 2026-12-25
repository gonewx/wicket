// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package contexts

import "encoding/json"

// logoutNotificationMessageType is the value of the MessageType field, which
// keeps the handle of another kind of message from being read as a logout
// notification.
const logoutNotificationMessageType = "logout_notification"

type logoutNotificationFields LogoutNotificationContext

// MarshalJSON writes the context with its MessageType field.
//
// A struct that embeds LogoutNotificationContext takes this method over and
// loses its own fields when it is written as JSON: hold the context in a named
// field.
func (c LogoutNotificationContext) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MessageType string
		logoutNotificationFields
	}{logoutNotificationMessageType, logoutNotificationFields(c)})
}

// UnmarshalJSON reads what MarshalJSON wrote. JSON of another message type,
// or without a type, gives an empty context and no error.
func (c *LogoutNotificationContext) UnmarshalJSON(data []byte) error {
	var fields logoutNotificationFields
	var form struct{ MessageType string }
	if json.Unmarshal(data, &form) == nil && form.MessageType == logoutNotificationMessageType {
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
	}
	*c = LogoutNotificationContext(fields)
	return nil
}
