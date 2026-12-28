# Wicket

OpenID Connect / OAuth 2.0 身份认证服务器库（Go 中间件）。

Wicket 作为中间件嵌入宿主 HTTP 应用，提供 OIDC/OAuth 2.0 协议端点（授权、令牌、发现、用户信息、内省、令牌撤销、会话管理、CIBA），并支持多种外部身份提供者（Google、Facebook、Apple）与 JWT Bearer 认证。

## 特性

- OIDC 授权码流（含 PKCE）、Discovery、UserInfo、Introspection
- 令牌端点：`authorization_code`、`refresh_token`、`client_credentials`、CIBA、设备码（`urn:ietf:params:oauth:grant-type:device_code`）
- 令牌撤销（RFC 7009）：`POST /connect/revocation`，客户端认证与令牌端点相同（含只凭 `client_id` 的公共客户端），可撤销 refresh token（连带同一用户、同一客户端的 reference access token）与 reference access token；discovery 宣告 `revocation_endpoint`，`EnableTokenRevocationEndpoint=false` 时端点返回 404 且不宣告。client 配置 `AccessTokenType=Reference` 时，令牌端点与授权端点签发的 access token 是由 64 个十六进制字符组成的不透明句柄，令牌本身写入 `ReferenceTokenStore`，可经内省查询、经撤销端点立即失效；默认形态（`AccessTokenType=Jwt`）的 client 行为不变，JWT access token 仍不可撤销：提交 JWT 形态的令牌（字符串含 `.`）返回 400 `unsupported_token_type`，不撤销，令牌在过期前仍然有效；例外是属于请求 client 的含 `.` 的 refresh 句柄（宿主自行写入或迁移来的），`token_type_hint` 为 `refresh_token` 或缺省时照常撤销并返回 200（含 `.` 的 reference 句柄仍返回 400）；`token_type_hint` 与令牌实际类型不符时会继续查找另一类型并撤销。认证失败返回 `invalid_client`（带 `Authorization` 头时 401 并附 `WWW-Authenticate`，否则 400）；不含 `.` 的未知、已撤销或属于其他客户端的令牌返回 200（他人令牌静默不撤销）；不支持的 `token_type_hint` 返回 400 `unsupported_token_type`；详见 [docs/api-contracts.md](docs/api-contracts.md)
- 设备授权流（RFC 8628）：`POST /connect/deviceauthorization`，客户端认证方式与令牌端点相同，公共客户端只需 `client_id`；设备在令牌端点以 device_code 授权类型轮询，按 RFC 8628 返回 `authorization_pending`、`slow_down`、`access_denied`、`expired_token`，同一 device_code 只能兑换一次，并发兑换也只有一个成功。wicket 不带验证页面：宿主的验证页面经 `services.DeviceFlowInteractionService` 按 user code 取授权上下文，再批准（可收窄 scope，传入的已认证主体至少要有 `sub`）或拒绝。不提供"记住同意"，每次都须用户明确批准；user code 的尝试限速由宿主验证页面负责。discovery 宣告 `device_authorization_endpoint`，`EnableDeviceAuthorizationEndpoint=false` 时端点返回 404 且不宣告。轮询间隔默认 5 秒（`DeviceFlow.Interval`），客户端可用 `PollingInterval` 同时覆盖设备授权响应宣告的 `interval` 与令牌端点的节流间隔。其他已知限制见 [API 端点](docs/api-contracts.md)
- Back-Channel Logout 发送（OIDC Back-Channel Logout 1.0）：开启 server-side sessions（`ServerSideSessions.Enabled`）且 check-session 端点开启时提供，discovery 宣告 `backchannel_logout_supported` / `backchannel_logout_session_supported`；默认装配不开启 server-side sessions，因此不宣告、不发送。宿主以缺省登录方案调用 `auth.Service.SignIn` 时，wicket 自动经 `services.UserSession.CreateSessionId` 建立会话并写会话 cookie（宿主自行调用 `CreateSessionId` 也只建立一份会话）。用户经 `/connect/endsession` 登出、浏览器加载宿主登出页渲染的回调 iframe 时，wicket 为该会话中登记了 `BackChannelLogoutUri` 的客户端签发 `typ=logout+jwt` 的 logout token（两分钟有效，带 `sid` 与 `sub`，不带 `nonce`），以表单 POST 并发投递，最多等待 5 秒；单个 RP 失败只记日志，不影响登出。缺省 HTTP client 5 秒超时且不跟随重定向；宿主自行注入的 client 不必设置超时：每次投递以 5 秒为上界（client 自身超时更短时以其为准）；wicket 对注入的 client 浅拷贝后同样强制不跟随重定向（3xx 按投递失败，宿主自设的 `CheckRedirect` 不会被调用），不修改宿主的 client 对象。开启 server-side sessions 时 ID Token 带 `sid`；宿主以浏览器会话批准设备授权时，设备客户端同样记入该会话、随登出收到 logout token（会话不可用时丢弃 `sid`）。已知限制见 [API 端点](docs/api-contracts.md)
- 端点开关：授权（含授权回调）、令牌、内省、CIBA 端点各有 `Endpoints.Enable*` 开关（`EnableAuthorizeEndpoint`、`EnableTokenEndpoint`、`EnableIntrospectionEndpoint`、`EnableBackchannelAuthenticationEndpoint`），关闭后端点对任何请求返回 404 且 discovery 不宣告，默认均开启；开关不联动，直接构造 handler 时的情形与已知限制详见 [docs/api-contracts.md](docs/api-contracts.md)
- Discovery 按当前装配实际可服务的能力输出宣告（已注册路由、能力实现与客户端认证解析器），未落地的能力不会出现在文档中
- 外部 IdP：Google / Facebook / Apple / JWT Bearer
- 无状态令牌验证三件套：`oidcverify`（本地验签）、`wechatverify`（微信服务端交换）、`phoneverify`（阿里号码认证）
- 存储端口三族（storage / session / keymgmt）+ 契约测试套件（`storagetest` / `sessiontest` / `keymgmttest`）
- 自动签名密钥管理，默认关闭：生成、提前发布、轮换签名密钥，私钥加密后存入宿主注入的密钥存储；启用方法、`Freeze()` 的检查与切换步骤见 [docs/api-contracts.md](docs/api-contracts.md#自动签名密钥管理默认关闭)
- 官方 PostgreSQL 适配器：[github.com/gonewx/wicket-pg](https://github.com/gonewx/wicket-pg)；当前 `v0.7.0` 面向 wicket v0.30.0（契约套件 7.1.0）；wicket v0.27.0 至 v0.29.0 用 `v0.6.0`，wicket v0.15.0 至 v0.17.0 用 `v0.5.0`，v0.18.0 至 v0.26.0 没有对应版本；从 wicket-pg v0.5.0 及以前升级须停机迁移，各版本对应关系见[存储持久化接入指南「PostgreSQL 适配器」](docs/storage-persistence-guide.md#postgresql-适配器)

## 快速开始

[examples/quickstart](examples/quickstart) 是一个能直接运行的完整宿主（一个 Web 客户端、一个 API、一个用户 alice / alice，全部在内存中），有端到端测试覆盖授权码流、userinfo、内省、刷新与登出：

```bash
GOWORK=off go run ./examples/quickstart
```

装配部分如下；登录、同意、登出、错误页与登录 cookie 由宿主提供，见同目录的 `pages.go` 与 `cookie.go`：

```go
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
```

少了其中一项时的现象：

| 缺少 | 现象 |
|---|---|
| `SetValidationKeysStores` | JWKS 为空，userinfo 与内省不认本服务签发的 JWT；`Freeze` 记 WARN |
| `SetIdentityScopes` / `SetApiScopes` | 请求对应 scope 答 `invalid_scope` |
| cookie handler 或 `AddScheme` | 登录不生效，用户反复回到登录页 |
| `UserInteraction.LoginUrl` | 未登录用户没有登录页可去；`Freeze` 记 WARN |
| API 资源或 API scope 的 `UserClaims` | access token 没有角色、邮箱等用户声明，见 [令牌里的用户声明](docs/api-contracts.md#令牌里的用户声明) |
| 对 secret 取 `utils.Sha256` | 客户端认证失败（存储的是哈希，不是明文） |
| `Freeze()` | `UseWicket()` panic |

## 日志

没有调用 `cfg.SetLogger` 时，日志以 JSON 写到标准输出，级别为 INFO。要改级别或去向，在 `Freeze()` 之前设置自己的 `*slog.Logger`，例如 `cfg.SetLogger(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))`。DEBUG 日志量大，还可能含用户标识与地址，只在开发时使用。各级别的含义见[日志级别](docs/api-contracts.md#日志级别)。

## 文档

- [文档索引](docs/index.md)
- [架构](docs/architecture.md)
- [API 端点](docs/api-contracts.md)
- [开发指南](docs/development-guide.md)
- [存储持久化接入指南](docs/storage-persistence-guide.md)
- [外部认证提供者配置指南](docs/external-providers-guide.md)

## 要求

- Go 1.27 工具链（mise pin `1.27`，跟随最新补丁版）

**Go 版本支持策略**：wicket 只支持当前最新 Go 语言线，go.mod 的 go directive 即下游最低版本，抬线视为发布决策并记入 CHANGELOG。抬线步骤见开发指南的[「Go 工具链抬版清单」](docs/development-guide.md#go-工具链抬版清单)。

## 许可证

Apache 2.0，详见 [LICENSE](LICENSE) 与 [PROVENANCE.md](PROVENANCE.md)。
