// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package auth

type RemoteHandlerOverride interface {
	// Authenticate the user identity with the identity provider.
	// The method process the request on the endpoint defined by CallbackPath.
	//
	// A step that writes a response should return Handled. One that writes and
	// returns Skipped, None or success is treated as handled, without sign-in
	// or redirect.
	HandleRemoteAuthenticate() (*HandleRequestResult, error)
	CreateEvents() any
}
