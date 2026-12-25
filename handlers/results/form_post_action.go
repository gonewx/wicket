// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import "html"

// formPostAction writes a redirect URI as the value of the action attribute of
// the form_post page. The browser reads the same URI back. html/template does
// not fit here: it replaces addresses with a scheme of their own.
func formPostAction(uri string) string {
	return html.EscapeString(uri)
}
