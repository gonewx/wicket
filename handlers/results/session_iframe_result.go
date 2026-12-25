// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package results

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"

	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/internal/sessionstate"
)

// SessionIframeResult is the check session page, which relying parties embed
// to learn whether the session of the user changed (OpenID Connect Session
// Management 1.0, section 3.2). Any site may embed it, so the response does not
// restrict framing.
type SessionIframeResult struct {
	options *config_options.WicketOptions
}

func NewSessionIframeResult(options *config_options.WicketOptions) *SessionIframeResult {
	return &SessionIframeResult{options: options}
}

func (r *SessionIframeResult) Execute(w http.ResponseWriter, _ *http.Request) error {
	// json.Marshal escapes <, > and &, so the value cannot end its element.
	config, err := json.Marshal(sessionstate.NewPageConfig(r.options))
	if err != nil {
		return err
	}
	script := sessionstate.Script()
	hash := sha256.Sum256([]byte(script))
	AddScriptCspHeaders(w, r.options.Csp, "sha256-"+base64.StdEncoding.EncodeToString(hash[:]))

	page := "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Check session</title>\n" +
		"<script id=\"check-session-config\" type=\"application/json\">" + string(config) + "</script>\n" +
		"<script>" + script + "</script>\n</head>\n<body></body>\n</html>\n"
	return HttpRespWriteHtml(w, []byte(page), "")
}
