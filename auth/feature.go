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
	// AccessDeniedPath redirect and the default return address after login. It is not checked or encoded in any of
	// these uses, but a complete default return address that is not local, or whose path holds a raw backslash, is
	// replaced by "/", see SetOriginalPath.
	SetOriginalPathBase(value string)

	// OriginalPath returns the original path. When it is used as the return address (the default return address after
	// login) the value must be in the percent-encoded form of the browser's request path; it is not encoded, and it is
	// replaced only when the resulting address is not local or its path holds a raw backslash, see SetOriginalPath.
	OriginalPath() string

	// SetOriginalPath sets the original path, without the path base and the query. When it is used as the return
	// address (the default return address after login) the value must be in the percent-encoded form of the browser's
	// request path (for example "/a%3Fb", not "/a?b"; URL.EscapedPath of the request gives it, URL.Path does not),
	// because it goes there unchanged, after OriginalPathBase. It is not encoded; an empty value is used as it is. When
	// the complete default return address (OriginalPathBase, this value and the query of the request) is not empty and
	// not a local URL (see utils.IsLocalUrl), for example "//host/x" with an empty path base, or only "?x=1", or when its
	// path (the part before the first '?') holds a raw backslash, for example "/./\host/x", the whole address, query
	// included, is replaced by "/". A backslash in the query and "%5C" in the path are left as they are.
	SetOriginalPath(value string)
}
