// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package events

import (
	"fmt"
	"net/http"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/claims"
)

// ErrFailWithoutError is the failure recorded when RemoteContext.Fail is called
// with a nil error. It wraps wicket.InvalidOperationException.
var ErrFailWithoutError = fmt.Errorf("RemoteContext.Fail was called without an error. %w", wicket.InvalidOperationException)

// RemoteContext Base context for remote authentication.
type RemoteContext[T auth.SchemeOptions[T]] struct {
	*HandleRequestContext[T]

	Principal  *claims.ClaimsPrincipal
	Properties *auth.Properties
}

func NewRemoteContext[T auth.SchemeOptions[T]](
	r *http.Request,
	w http.ResponseWriter,
	scheme *auth.Scheme,
	options T,
	properties *auth.Properties,
) *RemoteContext[T] {
	if properties == nil {
		properties = auth.NewProperties()
	}
	return &RemoteContext[T]{
		HandleRequestContext: NewHandleRequestContext(r, w, scheme, options),
		Properties:           properties,
	}
}

// Success Calls success creating a ticket with the Principal and Properties
func (c *RemoteContext[T]) Success() {
	c.Result = auth.HandleRequestSuccess(auth.NewTicket(c.Principal, c.Scheme.Name, c.Properties))
}

// Fail Indicates that authentication failed. A nil err is still a rejection:
// the failure recorded is then ErrFailWithoutError.
func (c *RemoteContext[T]) Fail(err error) {
	if err == nil {
		err = ErrFailWithoutError
	}
	c.Result = auth.HandleRequestFail(err, nil)
}
