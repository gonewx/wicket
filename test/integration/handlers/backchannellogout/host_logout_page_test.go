// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package backchannellogout

import (
	"html/template"
	"log/slog"
	"net/http"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
)

// The code below is the complete example of the host's logout page in
// docs/api-contracts.md. Keep the two the same.

// logoutPage 是登出页。html/template 会转义来自请求的内容，例如 ClientName。
// 表单没有 action，提交到当前地址，logoutId 因此保留。
var logoutPage = template.Must(template.New("").Parse(`<!doctype html><title>登出</title>
{{if .Ask}}<form method="post"><p>{{with .ClientName}}{{.}} 请求登出。{{end}}确定要登出吗？</p><button>登出</button></form>
{{else}}<p>已登出。</p>{{with .ReturnTo}}<p><a href="{{.}}">返回 {{$.ClientName}}</a></p>{{end}}
{{with .SignOutIFrameUrl}}<iframe hidden src="{{.}}"></iframe>{{end}}{{end}}`))

// logoutHandler 挂在 UserInteraction.LogoutUrl 上，GET 与 POST 都用它。
// CrossOriginProtection 以 403 拒绝其他网站提交的确认。
func logoutHandler() http.Handler {
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(logout))
}

func logout(w http.ResponseWriter, r *http.Request) {
	scope := hosting.ScopeFrom(r.Context())
	interaction := godi.GetRequired[services.InteractionService](scope)

	// 先取上下文，再登出，再写响应：SignOut 之后取不到会话，写响应之后写不了 cookie。
	request, err := interaction.GetLogoutContext(r.Context(), r.URL.Query().Get("logoutId"))
	if err != nil {
		slog.Error("logout context", slog.String("error", err.Error()))
	}
	if request == nil {
		http.Error(w, "sign-out failed", http.StatusInternalServerError)
		return
	}

	// 提交确认表单就是用户的确认，不再看 ShowSignoutPrompt。
	ask := r.Method != http.MethodPost && request.ShowSignoutPrompt()
	if !ask {
		if err := godi.GetRequired[auth.Service](scope).SignOut(r, w, "", auth.NewProperties()); err != nil {
			http.Error(w, "sign-out failed", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = logoutPage.Execute(w, map[string]any{
		"Ask":        ask,
		"ClientName": request.ClientName,
		// 地址已按客户端登记核对，可以是原生应用的自定义 scheme。
		// template.URL 不再过滤 scheme：不要登记 javascript:、data: 这类地址。
		"ReturnTo":         template.URL(request.PostLogoutRedirectUri),
		"SignOutIFrameUrl": request.SignOutIFrameUrl,
	})
}
