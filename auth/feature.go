// Copyright (c) .NET Foundation and Contributors. All rights reserved.
// Licensed under the MIT License. See License.txt in the project root for license information.
// Modifications Copyright 2026 Decker.

package auth

// Feature Used to capture path info so redirects can be computed properly
type Feature interface {
	// OriginalPathBase returns the original path base. It is in the percent-encoded form of the browser's request
	// path and contains no ';', see SetOriginalPathBase.
	OriginalPathBase() string

	// SetOriginalPathBase sets the original path base. The value must be in the percent-encoded form of the
	// browser's request path (for example "/my%20app", not "/my app") and must not contain ';', because it goes
	// unchanged into the Path of the correlation cookie and into the redirect_uri. It also prefixes the
	// AccessDeniedPath redirect and the default return address after login. It is not checked or encoded.
	SetOriginalPathBase(value string)

	// OriginalPath returns the original path. When it is used as the return address (the default return address after
	// login) the value must be in the percent-encoded form of the browser's request path; it is not checked or
	// encoded, see SetOriginalPath.
	OriginalPath() string

	// SetOriginalPath sets the original path, without the path base and the query. When it is used as the return
	// address (the default return address after login) the value must be in the percent-encoded form of the browser's
	// request path (for example "/a%3Fb", not "/a?b"; URL.EscapedPath of the request gives it, URL.Path does not),
	// because it goes there unchanged, after OriginalPathBase. It is not checked or encoded; an empty value is used as
	// it is.
	SetOriginalPath(value string)
}
