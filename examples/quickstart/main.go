// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Command quickstart is a complete wicket host for development: one web client,
// one API, one user (alice / alice) and everything in memory.
//
// Run it with "go run ./examples/quickstart" and start a code flow at
// http://localhost:8080/connect/authorize.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"log"
	"net/http"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	authcore "github.com/gonewx/wicket/auth/core"
	config_options "github.com/gonewx/wicket/config/options"
	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/models"
	"github.com/gonewx/wicket/server"
	"github.com/gonewx/wicket/storage"
	storage_memory "github.com/gonewx/wicket/storage/memory"
	storage_models "github.com/gonewx/wicket/storage/models"
	"github.com/gonewx/wicket/tokens"
	"github.com/gonewx/wicket/utils"
)

const (
	clientId     = "web"
	clientSecret = "web-secret"
	redirectUri  = "http://localhost:3000/callback"
	apiName      = "api"
	apiSecret    = "api-secret"
)

func main() {
	handler, closeServer, err := newHandler("http://localhost:8080")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = closeServer() }()
	log.Print(http.ListenAndServe("localhost:8080", handler))
}

// newHandler assembles the server for issuer, the base URL clients reach it at.
func newHandler(issuer string) (http.Handler, func() error, error) {
	root, err := di.NewRoot()
	if err != nil {
		return nil, nil, err
	}
	cfg := root.ServerConfig()

	// 签名密钥：签名凭据与验证公钥须成对注入。生产环境从安全存储加载，不要每次启动生成。
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	credential, err := tokens.NewSigningCredentials(key, tokens.WithAlgorithm("RS256"), tokens.WithKid("key-1"))
	if err != nil {
		return nil, nil, err
	}
	cfg.SetSigningCredentialStores([]storage.SigningCredentialStore{storage_memory.NewMemorySigningCredentialStore(credential)})
	cfg.SetValidationKeysStores([]storage.ValidationKeysStore{storage_memory.NewMemoryValidationKeysStore([]*models.SecurityKeyInfo{
		{Key: &key.PublicKey, SigningAlgorithm: "RS256", KeyId: "key-1"},
	})})

	// 数据保护：不开启时，消息句柄可被读取和伪造，登出页总会要求确认。
	// 生产环境从安全存储加载密钥，多个实例共用同一个。
	dataProtectionKey := make([]byte, 32)
	if _, err := rand.Read(dataProtectionKey); err != nil {
		return nil, nil, err
	}
	cfg.EnableDataProtection()
	cfg.SetDataProtectionKey(dataProtectionKey)

	// scope 与 API：客户端只能申请这里登记过的 scope。
	cfg.SetIdentityScopes([]*storage_models.IdentityResource{
		storage_models.IdentityResourcesOpenId(),
		storage_models.IdentityResourcesProfile(),
	})
	scope := storage_models.NewApiScope()
	scope.Name = "api"
	cfg.SetApiScopes([]*storage_models.ApiScope{scope})
	api := storage_models.NewApiResource()
	api.Name = apiName
	api.Scopes = []string{"api"}
	api.ApiSecrets = []*storage_models.Secret{sharedSecret(apiSecret)} // API 调用内省端点的凭据
	cfg.SetApiResources([]*storage_models.ApiResource{api})

	// 客户端
	client := storage_models.NewClient()
	client.ClientId = clientId
	client.ClientSecrets = []*storage_models.Secret{sharedSecret(clientSecret)}
	client.RedirectUris = []string{redirectUri}
	client.AllowedScopes = []string{"openid", "profile", "api", "offline_access"}
	client.AllowOfflineAccess = true
	client.RequireConsent = true // 每次授权都经过同意页，默认为 false
	if err := client.SetAllowedGrantTypes(wicket.GrantTypesCode); err != nil {
		return nil, nil, err
	}
	cfg.SetClients([]*storage_models.Client{client})

	// 登录 cookie 由宿主提供：注入 handler，并登记同名方案。
	sessions := newSessions()
	cfg.SetAuthenticationHandlerProvider(wicket.DefaultCookieAuthenticationScheme, func(godi.Provider) auth.Handler {
		return &cookieHandler{sessions: sessions}
	})
	if err := godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(
		auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie"),
	); err != nil {
		return nil, nil, err
	}

	// 签发者与宿主页面的地址
	options := godi.GetRequired[*config_options.WicketOptions](root)
	options.IssuerUri = issuer
	options.UserInteraction.LoginUrl = loginPath
	options.UserInteraction.LoginReturnUrlParameter = returnUrlParameter
	options.UserInteraction.LogoutUrl = logoutPath
	options.UserInteraction.ConsentUrl = consentPath
	options.UserInteraction.ConsentReturnUrlParameter = returnUrlParameter
	options.UserInteraction.ErrorUrl = errorPath

	cfg.AllowInMemoryFallback() // 仅开发环境：生产应注入全部必需 store 并去掉此调用
	cfg.Freeze()                // 启动期校验，不满足即 panic；之后不能再改配置，未调用则 UseWicket 会 panic

	srv, err := server.DefaultServer(root)
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc(loginPath, login)
	mux.HandleFunc(consentPath, consent)
	mux.HandleFunc(logoutPath, logout)
	mux.HandleFunc(errorPath, showError)
	return srv.UseWicket()(mux), root.Close, nil
}

// sharedSecret registers a secret by its hash, the form it is compared in.
func sharedSecret(value string) *storage_models.Secret {
	secret := storage_models.NewSecret()
	secret.Value = utils.Sha256(value)
	return secret
}
