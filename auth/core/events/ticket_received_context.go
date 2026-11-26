// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package events

import (
	"net/http"

	"github.com/gonewx/wicket/auth"
)

type TicketReceivedContext[T auth.RemoteOptions[T]] struct {
	*RemoteContext[T]

	// Gets or sets the URL to redirect to after signin. When it is local
	// (utils.IsLocalUrl) or a reference without a scheme and authority that
	// http.Redirect resolves against the request path (url.Parse succeeds with
	// empty Scheme and Host), the redirect sends every raw backslash before its
	// first "?" as "%5C". Other addresses are sent unchanged.
	ReturnUri string
}

func NewTicketReceivedContext[T auth.RemoteOptions[T]](
	r *http.Request,
	w http.ResponseWriter,
	scheme *auth.Scheme,
	options T,
	ticket *auth.Ticket,
) *TicketReceivedContext[T] {
	c := &TicketReceivedContext[T]{
		RemoteContext: NewRemoteContext(r, w, scheme, options, ticket.Properties),
	}

	c.RemoteContext.Principal = ticket.Principal

	return c
}
