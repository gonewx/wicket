// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package utils

import (
	"net/http"
	"strings"
)

// AddVary names field in the Vary header unless it is named there already.
func AddVary(header http.Header, field string) {
	for _, value := range header.Values("Vary") {
		for name := range strings.SplitSeq(value, ",") {
			if name = strings.TrimSpace(name); name == "*" || strings.EqualFold(name, field) {
				return
			}
		}
	}
	header.Add("Vary", field)
}
