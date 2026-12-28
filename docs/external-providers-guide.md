# 外部认证提供者配置指南

## 概述

Wicket 支持多种外部身份提供者（IdP），允许用户通过第三方账号登录。外部提供者分为两类：

1. **OAuth 认证处理器**（`auth/google`、`auth/facebook`、`auth/jwt`）— 处理完整的 OAuth 授权码流，将外部用户映射为本地 Claims
2. **OIDC 令牌验证器**（`oidcverify`）— 验证外部 IdP 签发的 ID Token（用于前端已获取令牌后由后端验证的场景）

## 架构概览

```
宿主应用
    │
    ├── ServerConfig.AddGoogleLogin / AddFacebookLogin / AddOAuthLogin(scheme, configure)
    │       → 用内置处理器登记外部登录，方案名自定，见「登记外部登录」
    │
    ├── ServerConfig.SetAuthenticationHandlerProvider(scheme, factory)
    │       → wicket / wicket.external（Cookie 方案）：注入宿主 Handler（wicket 不内置）
    │       → Google / Facebook / JWT Bearer：注入自定义 Handler（覆盖内置默认）
    │
    └── di/dsl_core.go 内置注册
            → Google / Facebook / JWT Bearer Handler
            → Cookie 方案未注入时回落 unsupported handler
```

认证中间件链：
```
请求 → 动态方案中间件（目前不起作用）→ 核心认证中间件 → 端点路由
```

---

## 回调路径规则

本节适用于 Google 与 Facebook 的 `CallbackPath`。

`auth/core` 的 `RemoteOptions.Validate` 强制以下约束：`CallbackPath` 不得为空或仅含空白，须以 `/` 开头且首尾不带空白，且不得含 `?`、`#`、`%`、`;`、`\` 或控制字符，不得以 `.` 或 `..` 作为完整路径段（如 `/a/../cb`），并须为合法 UTF-8。

填写未编码的路径。关联 cookie 的 Path（在 cookie builder 上显式设置的 Path 除外，原样使用；没有设置 feature 时即为回调路径；名称以 `__Host-` 开头时为 `/`）与 `redirect_uri`（授权请求与 code 兑换取值相同）使用同一百分号编码形式（`auth/core` 的 `EncodeCallbackPath`）：空格、`"`、`<`、`>`、`^`、`` ` ``、`{`、`}` 与非 ASCII 字符按 UTF-8 字节编码为大写 `%XX`，其余允许的字符（包括 `!`、`'`、`(`、`)`、`*`、`[`、`]`、`|`）保留原样。例如 `/a b` 对应 `/a%20b`，`/signin-回调` 对应 `/signin-%E5%9B%9E%E8%B0%83`，`/signin-google` 不变。`[`、`]`、`|` 严格按 RFC 3986 不属于 path 字符，含它们的 `redirect_uri` 不是严格合法的 URI。

配置与部署时还须注意：

- **登记**：自定义 `CallbackPath` 后，须在提供者后台同步登记完整的回调 URL（协议、主机、路径基与回调路径），路径用上述编码形式（如 `https://example.com/a%20b`）。
- **精确匹配**：handler 把 `CallbackPath` 与其收到的请求的解码后路径（`r.URL.Path`）逐字符比较，区分大小写与尾部斜杠：`/cb` 不匹配 `/CB` 或 `/cb/`。`OriginalPathBase` 不参与比较。
- **路径互不相同**：同时启用的各方案（包括同一提供者的多个方案）须使用互不相同的 `CallbackPath`；`Validate` 不检查跨方案冲突。用 `Add…Login` 登记的方案由 `Freeze` 检查，也不能与 wicket 的端点同路径；与自建处理器的冲突不检查，请自行保证不同。
- **避免连续斜杠**：如 `//cb` 或 `/a//cb`；`Validate` 不检查，而请求路径若在途中被改写，就不再匹配。
- **`OriginalPathBase`**：宿主经 `auth.Feature` 的 `SetOriginalPathBase` 设置的值须为浏览器请求路径的百分号编码形式（如 `/my%20app`，而非 `/my app`），且不得含 `;`。该值不经校验或编码，原样进入关联 cookie 的 Path 与 `redirect_uri`，也是 `AccessDeniedPath` 跳转与登录后默认返回地址的前缀（默认返回地址整体非本地，或其路径部分含原始反斜杠时，被 `/` 替换，见下条）。末尾不要带 `/`，否则与 `CallbackPath` 拼接后出现连续斜杠；值为 `/` 时默认返回地址还会以 `//` 开头，从而被换成 `/`。
- **`OriginalPath`**：宿主经 `auth.Feature` 的 `SetOriginalPath` 设置的值须为浏览器请求路径的百分号编码形式（如 `/a%3Fb`，而非 `/a?b`；取 `r.URL.EscapedPath()`，而非 `r.URL.Path`），不含路径基与查询串。该值（含空串）不经编码，原样接在 `OriginalPathBase` 之后，作为登录后默认返回地址的路径；须同时设置它与 `OriginalPathBase`，只设后者时路径为空。未设置 feature 时用请求的编码路径（`r.URL.EscapedPath()`）。查询串总取自请求；拼出的完整默认返回地址（路径基、路径与查询串，无论是否设置 feature）若非空且不是本地地址（`utils.IsLocalUrl`，如路径基为空时的 `//host/x`，或只有查询串的 `?x=1`），或其路径部分（首个 `?` 之前）含原始反斜杠（如 `/./\host/x`；查询串中的反斜杠与路径中的 `%5C` 不算），则整体（含查询串）换成 `/`。challenge 已设置 `RedirectUri` 时不使用默认返回地址，也不做该检查；但登录后跳转时，若最终的 `ReturnUri`（来自 `RedirectUri` 或由 `OnTicketReceived` 改写）是本地地址（`utils.IsLocalUrl`），或是 `http.Redirect` 会当作相对地址处理的引用（`url.Parse` 成功且无 scheme 与 host，如 `./\host`、`x/../\host`、`/\host`、`\\host`、`///\host`；`http.Redirect` 会把它拼到回调目录并清理点段），首个 `?` 之前的每个原始反斜杠在 `Location` 中编码为 `%5C`（如 `/./\host/x` 跳到 `/%5Chost/x`，`x/../\host` 跳到 `/%5Chost`），存入 state 的值不变。查询串、已编码的 `%5C`、带 scheme 的绝对地址（如 `https://host/a\b`）、带非空 authority 的 `//host/a\b`，以及 `url.Parse` 解析失败的非本地值（如 `//\host`，`http.Redirect` 原样发送）不受影响。

---

## Google

### 基本信息

| 属性 | 值 |
|------|-----|
| Scheme 名 | `Google`（`wicket.GoogleAuthenticationScheme`） |
| 显示名 | Google |
| 协议 | OAuth 2.0 授权码流 |
| 授权端点 | `https://accounts.google.com/o/oauth2/v2/auth` |
| 令牌端点 | `https://oauth2.googleapis.com/token` |
| 用户信息端点 | `https://www.googleapis.com/oauth2/v2/userinfo` |
| 回调路径 | `/signin-google` |
| 默认 Scope | `openid`、`profile`、`email` |

### 配置选项（`google.Options`）

继承自 `oauthcore.Options`，额外字段：

| 字段 | 类型 | 说明 |
|------|------|------|
| `AccessType` | `*string` | `"online"`（默认）或 `"offline"`（获取 refresh token） |

基类关键字段（`oauthcore.Options`）：

| 字段 | 说明 |
|------|------|
| `ClientId` | Google Cloud Console 分配的 Client ID |
| `ClientSecret` | 对应的 Client Secret |
| `CallbackPath` | 回调路径（默认 `/signin-google`）；约束见[回调路径规则](#回调路径规则) |
| `Scope` | 请求的权限列表 |
| `UsePkce` | 是否启用 PKCE |

### 默认 Claims 映射

| Claim Type | JSON 字段 |
|------------|-----------|
| `NameIdentifier` | `id` |
| `Name` | `name` |
| `GivenName` | `given_name` |
| `Surname` | `family_name` |
| `urn:google:profile` | `link` |
| `Email` | `email` |

### 登记外部登录

在 `cfg.Freeze()` 之前调用。方案由 `Freeze` 登记，不要再调用 `AddScheme`。`wicket.external` 方案和它的处理器仍由宿主提供。

```go
func addLogins(cfg *di.ServerConfig) {
	googleId, googleSecret := os.Getenv("GOOGLE_CLIENT_ID"), os.Getenv("GOOGLE_CLIENT_SECRET")
	provider := &http.Client{Timeout: 10 * time.Second}

	cfg.AddGoogleLogin(wicket.GoogleAuthenticationScheme, func(o *google.Options) {
		o.SetClientId(googleId)
		o.SetClientSecret(googleSecret)
		o.SetBackchannel(provider)
	})
	cfg.AddGoogleLogin("Google-Partner", func(o *google.Options) {
		o.SetClientId("partner-id")
		o.SetClientSecret(googleSecret)
		o.SetCallbackPath("/signin-google-partner")
	})
	facebookId, facebookSecret := os.Getenv("FACEBOOK_APP_ID"), os.Getenv("FACEBOOK_APP_SECRET")
	cfg.AddFacebookLogin(wicket.FacebookAuthenticationScheme, func(o *facebook.Options) {
		o.SetAppId(facebookId)
		o.SetAppSecret(facebookSecret)
	})
	exampleId, exampleSecret := os.Getenv("EXAMPLE_CLIENT_ID"), os.Getenv("EXAMPLE_CLIENT_SECRET")
	cfg.AddOAuthLogin("Example", func(o *oauthcore.Options) {
		o.SetClientId(exampleId)
		o.SetClientSecret(exampleSecret)
		o.SetCallbackPath("/signin-example")
		o.SetAuthorizationEndpoint("https://login.example.com/authorize")
		o.SetTokenEndpoint("https://login.example.com/token")
		o.SetUserInformationEndpoint("https://login.example.com/user")
		o.AddScope("profile")
		o.AddClaimAction(oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "id"))
		loginEvents := oauthcore.NewEvents[*oauthcore.Options]()
		loginEvents.OnCreatingTicket = readUser
		o.SetEvents(loginEvents)
	})
}

func readUser(ctx *oauthcore.CreatingTicketContext[*oauthcore.Options]) error {
	request, err := http.NewRequest(http.MethodGet, ctx.Options.UserInformationEndpoint(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+ctx.AccessToken())
	response, err := oauthcore.SendBackchannel(ctx.Request.Context(), ctx.Backchannel, request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("reading the user failed with status %d", response.StatusCode)
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return err
	}
	if len(body) > limit || !json.Valid(body) {
		return errors.New("the user is too large or not JSON")
	}
	ctx.RunClaimActionsWithData(string(body))
	if id := ctx.Identity().FindFirst(claims.NameIdentifier); id == nil || id.Value == "" {
		return errors.New("the user has no id")
	}
	return nil
}
```

`configure` 每个请求都会运行，也会并发运行，每次须设出相同的值。请在外面读取密钥、创建 `http.Client`，在里面只设置选项。wicket 不会关闭你的客户端。

缺少凭据、回调路径重复或选项不可用时，`Freeze` 会 panic 并指出方案与选项。

`AddOAuthLogin` 默认使用 PKCE。提供者因此拒绝请求时，用 `o.SetUsePkce(false)` 关闭。

**用户标识**：`AddOAuthLogin` 的登录必须在 `OnCreatingTicket` 里加上 `NameIdentifier` 或 `sub` 声明，值是字符串，取提供者给用户的固定标识，不要用邮箱或姓名。没有它，登录失败，谁也不会登录。`NameIdentifier` 与 `sub` 默认只收字符串；提供者的标识是数字时，去掉 `addLogins` 里对应的 claim action，在 `readUser` 检查标识之前自己转换：

```go
var user struct {
	Id json.Number `json:"id"`
}
if err := json.Unmarshal(body, &user); err != nil {
	return errors.New("the user is not valid JSON")
}
if user.Id != "" {
	ctx.Identity().AddClaim(claims.NewClaim(
		claims.WithClaimType(claims.NameIdentifier),
		claims.WithClaimValue(user.Id.String()),
		claims.WithClaimIssuer(ctx.Scheme.Name),
	))
}
```

推荐这种写法：数字与内容为数字的字符串（`42`、`"42"`）都得到 `42`；`id` 缺失、为 `null`、空字符串、其他文字或布尔值时不产生声明，登录失败，不会放行。提供者若用 `0` 表示没有标识，须自己拒绝它。

在映射的路径里明确转换（例如 `oauth.NewJsonKeyClaimAction(claims.NameIdentifier, "id.@tostr")`）也有效，但不推荐用于标识。这是宿主自己的选择，wicket 不再检查原来的类型：

- `id` 为 `null` 时标识是文本 `null`，为空字符串时是两个引号 `""`，为布尔值时是 `true` 或 `false`。这样的用户会得到同一个标识，登进同一个账号。路径里直接写出的固定文本（如 `!"x"`）也一样。
- `id` 为字符串 `"42"` 时，标识连引号一起保留，与数字 `42` 的标识不同。
- `id.@tostr` 也是带点的键名：数据里有同名的顶层成员时，先取该成员的值。

**其他声明**：`NewJsonKeyClaimAction` 与 `NewJsonSubKeyClaimAction` 把数字和布尔值写成字符串，数字保留原来的写法；列表的每个值各成一条声明；单个对象与 `null` 不产生声明。键名先按原样查找，例如 `https://example.com/role`；没有同名成员时按路径解析，例如 `picture.data.url`。布尔值为 `false` 时也有声明，请比较值，不要只看有没有。把 `email_verified` 一类的声明写进自己签发的令牌前，须还原成布尔值。提供者若允许用户自定义顶层字段名，标识与角色不要用带点的键名。

不要默认的映射时，先调用 `o.ClearClaimActions()`，再加自己的，其中必须有 `NameIdentifier`。换用另一个字段作标识，会使已有用户对不上原来的账号；该字段缺失或不是字符串时登录失败。v0.27.0 及更早的版本里这个调用不起作用，升级前请看 CHANGELOG 的升级步骤。

**只在有凭据的环境里提供登录**：把登记放在条件里。

```go
if googleId != "" {
	cfg.AddGoogleLogin(wicket.GoogleAuthenticationScheme, configureGoogle)
}
```

**本机开发**：关联 cookie 的名称带 `__Host-` 前缀并且总是 `Secure`。Chrome 在 `http://localhost` 和 `http://127.0.0.1` 上接受它，不需要改设置。只有用其他地址的普通 HTTP 开发时，才用下面三行。三行都要，不要用于生产：

```go
o.CorrelationCookie().SetName(authcore.CorrelationPrefix)
o.CorrelationCookie().SetSecurePolicy(cookiespkg.CookieSecurePolicySameAsRequest)
o.CorrelationCookie().SetSameSite(http.SameSiteLaxMode)
```

修改 `CorrelationCookie()` 返回的对象，不要用 `SetCorrelationCookie` 换成自己的 builder。

需要另写处理器时，继续使用 `SetAuthenticationHandlerProvider`。同一方案只能选一种办法。处理器只能由一个 goroutine 使用，请求作用域也不支持并发解析。同一请求里换了 `http.ResponseWriter` 再调用时，`Initialize` 会再运行一次，处理器须允许重复调用。

---

## Facebook

### 基本信息

| 属性 | 值 |
|------|-----|
| Scheme 名 | `Facebook`（`wicket.FacebookAuthenticationScheme`） |
| 显示名 | Facebook |
| 协议 | OAuth 2.0 授权码流 |
| 授权端点 | `https://www.facebook.com/v11.0/dialog/oauth` |
| 令牌端点 | `https://graph.facebook.com/v11.0/oauth/access_token` |
| 用户信息端点 | `https://graph.facebook.com/v11.0/me` |
| 回调路径 | `/signin-facebook` |
| 默认 Scope | `email` |

### 配置选项（`facebook.Options`）

| 字段 | 类型 | 说明 |
|------|------|------|
| `SendAppSecretProof` | `bool` | 是否发送 appsecret_proof（默认 `true`）；为 `true` 时，自定义 `UserInformationEndpoint` 自带的 `appsecret_proof` 会被按新 access token 计算的值替换，为 `false` 时则从请求中移除；两种情况下，端点自带的 `appsecret_time` 都会被移除 |
| `Fields` | `[]string` | 从 Graph API 获取的用户字段 |
| `CallbackPath` | `string` | 回调路径（默认 `/signin-facebook`），经 `SetCallbackPath` 设置；约束见[回调路径规则](#回调路径规则) |

Facebook 使用 `AppId` / `AppSecret` 术语（映射到 `ClientId` / `ClientSecret`）：

```go
opts.SetAppId("your-facebook-app-id")
opts.SetAppSecret("your-facebook-app-secret")
```

### 默认请求字段

`name`、`email`、`first_name`、`last_name`

可通过 `AddFields(...)` 追加：`birthday`、`gender`、`locale`、`link`、`location`、`timezone`、`age_range` 等。

### 默认 Claims 映射

| Claim Type | JSON 字段 |
|------------|-----------|
| `NameIdentifier` | `id` |
| `Email` | `email` |
| `Name` | `name` |
| `GivenName` | `first_name` |
| `Surname` | `last_name` |
| `DateOfBirth` | `birthday` |
| `Gender` | `gender` |
| `Locality` | `locale` |
| `urn:facebook:age_range_min` | `age_range.min` |
| `urn:facebook:age_range_max` | `age_range.max` |
| `urn:facebook:middle_name` | `middle_name` |
| `urn:facebook:link` | `link` |
| `urn:facebook:location` | `location.name` |
| `urn:facebook:timezone` | `timezone` |

### 验证要求

`Options.Validate()` 强制要求 `AppId` 和 `AppSecret` 非空，否则用 `AddFacebookLogin` 登记时 `Freeze` panic。登记方法见[登记外部登录](#登记外部登录)。它还校验 `CallbackPath`，见[回调路径规则](#回调路径规则)。

---

## JWT Bearer

### 基本信息

| 属性 | 值 |
|------|-----|
| Scheme 名 | `Bearer`（`wicket.JwtBearerAuthenticationScheme`） |
| 协议 | JWT 令牌验证（非 OAuth 授权码流） |
| 用途 | 验证 API 请求中的 Bearer Token |

### 配置选项（`jwt.Options`）

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `Authority` | `string` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `MetadataAddress` | `string` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `Audience` | `string` | — | 有效受众值；`TokenValidationParameters.ValidAudience` 为空时生效，非空时以后者为准。二者都为空则**不检查受众**，会接受同一签发者发给其他 API 的 token；此时默认只接受 `at+jwt` 类型（见表后）。资源服务器应设置其一 |
| `RequireHttpsMetadata` | `bool` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `Challenge` | `string` | 空（即 `Bearer`） | Bearer 质询的方案部分；空或全空白即 `Bearer`，可带参数（如 `Bearer realm="api"`，此时 error 等参数以 `, ` 追加）；仅 `IncludeBearerChallenge` 开启且 `DPoP` 为 nil 时使用 |
| `SaveToken` | `bool` | — | 验证后是否存储令牌到 Properties |
| `IncludeErrorDetails` | `bool` | `true`（`jwt.NewOptions`） | Bearer 质询是否带 `error="invalid_token"` 与固定映射的 `error_description`；仅 `IncludeBearerChallenge` 开启时生效 |
| `IncludeBearerChallenge` | `bool` | false | 仅 `DPoP` 为 nil 时生效：质询 401 带 RFC 6750 `WWW-Authenticate` 头，见下文"Bearer 质询"。容器构造的 handler 在高安全档位下自动开启；宿主手工构造 handler 时不受档位影响 |
| `RefreshOnIssuerKeyNotFound` | `bool` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `AutomaticRefreshInterval` | `time.Duration` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `RefreshInterval` | `time.Duration` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `TokenValidationParameters` | `*TokenValidationParameters` | — | 令牌验证参数；其 `RequireExpirationTime`（默认 false）开启后拒绝无 `exp` 的 token（`jwt.ErrTokenExpirationRequired`），见下文"要求过期时间" |
| `ValidateOptions` | `[]jwt.ValidateOption` | — | 附加的 jwx 校验，与 `TokenValidationParameters` 同时适用，令牌须全部满足。时钟、偏差、精度覆盖参数里的值，又被 `TokenValidationParameters.ValidateOptions` 覆盖。`WithResetValidators(true)` 被忽略并告警，是否检查有效期只由 `ValidateLifetime` 决定。用 `WithAudience` 检查受众不影响令牌类型的默认规则，请同时设 `Audience`。`WithClock(nil)` 与负的偏差使全部令牌被拒。自定义 `SecurityTokenValidator` 须自行执行收到的参数。在事件里改它不起作用；事件若整个替换 `TokenValidationParameters`，须把这些校验一并放进新的 `TokenValidationParameters.ValidateOptions`，否则它们随之丢失。设了它时，事件上下文的 `Options` 是每个请求的副本，在事件里所做的修改不会留到下一个请求 |
| `SecurityTokenValidators` | `[]SecurityTokenValidator` | `[SecurityTokenHandler]` | 验证器链 |
| `BackchannelHttpHandler` | `http.RoundTripper` | — | **已弃用，不起作用**，设置时记一条警告，见表后说明 |
| `DPoP` | `*jwt.DPoPValidation` | nil | DPoP 校验（RFC 9449），须由 `jwt.NewDPoPValidation` 构造；nil 关闭，见下文"DPoP 校验" |
| `DPoP` 的 `RequireDPoP`（`DPoPValidationConfig` 字段） | `bool` | false | 只接受 `DPoP` 方案：以 Bearer 出示的一切 token 在校验前以 `jwt.ErrDPoPRequired` 拒绝，无 token 质询只给 `DPoP algs="…"`；见下文"只接受 DPoP" |
| `RejectDPoPBoundBearerTokens` | `bool` | false | 仅 `DPoP` 为 nil 时生效：带 `cnf.jkt`（或 `cnf` 畸形 / 读不到）的 token 以 Bearer 出示时拒绝，答 401 `Bearer realm="wicket", error="invalid_token"`；见下文"DPoP 关闭时拒绝绑定 token" |

本 handler 不会自动获取元数据。须把签发者的公钥放进 `TokenValidationParameters.Keys`，并设 `ValidIssuer` 与 `Audience`；密钥轮换时由宿主更新。只设 `Authority` 不会检查签发者：任何签发者的令牌，只要由所配密钥签名就会被接受。

这类配置的警告在第一个用到该方案的请求时记录，每份 `Options` 一次；同一方案名最多为 16 份记录。`jwt.NewHandler` 的 logger 不可为 nil，否则认证时会 panic。

**接受哪些令牌类型**：默认接受 `typ` 为 `at+jwt` 的令牌；`typ` 为 `JWT` 或没写时，只有设了 `Audience` 或 `ValidAudience` 才接受；其他类型（内省响应、登出令牌、DPoP 证明等）一律拒绝，错误为 `jwt.ErrTokenTypeNotAccepted`。签发者使用其他类型时设 `TokenValidationParameters.ValidTypes`，空字符串表示允许不写。这个列表取代默认值，例如签发者两种都用时须写全：`[]string{"at+jwt", "JWT"}`。签发者只用 `at+jwt` 时，建议设为 `[]string{"at+jwt"}`。客户端断言等由 client 签名的 JWT 靠签名密钥不同来区分，因此不要让 client 与签发者共用密钥。

只在 `ValidateOptions` 里用 `WithAudience` 检查受众，不算设了受众。请把受众写到 `Audience`；做不到时，把签发者使用的全部类型列入 `ValidTypes`，此时 ID token 也可能被接受。因此拒绝令牌时，处理器会记一条警告，说明原因与改法；每份 `Options` 一次，同一方案最多 16 份。自定义 `SecurityTokenValidator` 须自行检查类型。

**密钥与算法**：接受 RSA、EC（P-256、P-384、P-521）、Ed25519 密钥与对称密钥，`none` 一律拒绝。算法须与密钥类型相配，密钥写了 `alg` 时还须与之相同。非对称密钥没写 `alg` 时按类型推定；对称密钥必须写明 `HS256`、`HS384` 或 `HS512`，否则不使用。写了 `alg` 的对称密钥一旦公开（例如出现在公开的 JWKS 里），任何人都能伪造令牌。`ValidAlgorithms` 可以进一步收窄，从远程 JWKS 取密钥时建议只列签发者使用的非对称算法。令牌带 `kid` 时只用同名密钥；没写时逐把尝试相容的密钥，超过 10 把则拒绝。

**`crit` 与嵌套令牌**：令牌的头里有 `crit` 时一律拒绝（RFC 7515 §4.1.11），错误为 `jwt.ErrTokenCriticalHeader`，因为处理器不支持任何扩展。内容是另一个令牌的嵌套令牌也拒绝。自定义 `SecurityTokenValidator` 须自行检查。

**用户标识**：principal 的 `claims.NameIdentifier` 只来自令牌的 `sub`；同名的私有声明会被丢弃，没有 `sub` 时也不例外。

### 集成示例

处理器不获取元数据，密钥、签发者与受众都由宿主提供。在进程启动时建立一次选项，由所有请求共用。以下代码使用这些导入：

```go
import (
	"context"
	"crypto"
	"log/slog"
	"net/http"
	"time"

	"github.com/gonewx/godi"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/gonewx/wicket"
	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/auth/jwt"
	"github.com/gonewx/wicket/di"
	optspkg "github.com/gonewx/wicket/di/options"
	"github.com/gonewx/wicket/services"
	svcimpl "github.com/gonewx/wicket/services/impl"
)
```

```go
// issuerKeys fetches the keys of the issuer and keeps them current until ctx ends.
func issuerKeys(ctx context.Context, jwksURL string) (jwk.Set, error) {
	cache, err := jwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		return nil, err
	}
	// Register waits for the first download; do not let it wait forever.
	registerCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = cache.Register(registerCtx, jwksURL,
		jwk.WithMinInterval(5*time.Minute), jwk.WithMaxInterval(time.Hour))
	if err != nil {
		return nil, err
	}
	return cache.CachedSet(jwksURL)
}

func bearerOptions(issuer, audience string, keys jwk.Set) optspkg.OptionsMonitor[*jwt.Options] {
	configure := func(o *jwt.Options) error {
		o.Audience = audience
		o.IncludeBearerChallenge = true
		o.TokenValidationParameters.ValidIssuer = issuer
		o.TokenValidationParameters.Keys = keys
		o.TokenValidationParameters.RequireExpirationTime = true
		return nil
	}
	return optspkg.NewOptionsMonitor(optspkg.NewOptionsFactory(
		[]optspkg.ConfigureOptions[*jwt.Options]{
			optspkg.NewConfigureNameOptions(wicket.JwtBearerAuthenticationScheme, configure),
		}, nil, nil))
}

func requireBearer(options optspkg.OptionsMonitor[*jwt.Options], logger *slog.Logger, next http.Handler) http.Handler {
	scheme := auth.NewScheme(wicket.JwtBearerAuthenticationScheme, "handler")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler := jwt.NewHandler(options, logger, svcimpl.SystemClock{})
		if err := handler.Initialize(r, w, scheme); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		result, err := handler.Authenticate()
		if err != nil || result == nil || !result.Succeeded() {
			if err := handler.Challenge(nil); err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}
```

`issuerKeys` 的 `ctx` 须在整个进程期间有效，取消后不再刷新密钥。首次下载最多等 10 秒，失败时返回错误，应结束启动。`logger` 不可为 nil。`next` 需要用户信息时，把 `result.Principal` 放进请求的 context。用法：`requireBearer(bearerOptions(issuer, "orders", keys), logger, api)`。

在 wicket 服务器进程内验证自己签发的令牌时，不要经 HTTP 取自己的 JWKS：启动时服务器还没有开始监听，只会等到超时。直接把签名凭据的公钥放进 `Keys`：

```go
// ownKeys holds the public key of the signing credential of this process.
func ownKeys(public crypto.PublicKey, keyID string, algorithm jwa.SignatureAlgorithm) (jwk.Set, error) {
	key, err := jwk.Import(public)
	if err != nil {
		return nil, err
	}
	if err := key.Set(jwk.KeyIDKey, keyID); err != nil {
		return nil, err
	}
	if err := key.Set(jwk.AlgorithmKey, algorithm); err != nil {
		return nil, err
	}
	keys := jwk.NewSet()
	return keys, keys.AddKey(key)
}
```

`keyID` 与 `algorithm` 须和签名凭据一致。换签名密钥时由宿主更新这个集合；启用自动密钥管理时密钥会定期更换，同样需要更新，否则换钥后令牌会被拒。然后让容器使用同一份选项：

```go
func useBearerOptions(cfg *di.ServerConfig, options optspkg.OptionsMonitor[*jwt.Options]) {
	cfg.SetAuthenticationHandlerProvider(wicket.JwtBearerAuthenticationScheme, func(p godi.Provider) auth.Handler {
		return jwt.NewHandler(
			options,
			godi.GetRequired[*slog.Logger](p),
			godi.GetRequired[services.SystemClock](p),
		)
	})
}
```

不要从容器取 `OptionsMonitor[*jwt.Options]`：那份选项没有密钥，会拒绝所有令牌。自备的选项不受高安全档位影响，需要的开关请自行打开。

### 事件钩子

JWT Handler 支持事件回调（通过 `jwt.Events`）：
- `OnMessageReceived` — 令牌提取前
- `OnTokenValidated` — 验证成功后。返回的错误留在认证结果的 `Failure`。事件里访问数据库失败时，请返回可识别的错误，由自己的中间件用 `errors.Is` 判断并答 500，而不是 401。
- `OnAuthenticationFailed` — 验证失败
- `OnForbidden` — 403 响应前触发（任何配置，含 DPoP）；调用 `ctx.HandleResponse()`（置 `ForbiddenContext.Handled`）后 handler 不再写响应，由应用自行写出
- `OnChallenge` — 401 质询前触发（任何配置）；调用 `ctx.HandleResponse()` 后 handler 不再写响应。`ctx.Error` 为本请求的认证错误或失败（仅在 handler 为质询查询认证结果时设置，见下文"Bearer 质询"；`Options.DPoP` 设置时恒查询）；Bearer 质询开启时可改写 `ctx.ErrorDescription` / `ctx.ErrorUri`。`Options.DPoP` 设置时这些描述字段不影响 DPoP 质询

事件回调返回 error 时，handler 记一条 Warn 日志（只记错误类型）并照常写默认的 401 / 403，即使回调已调用 `HandleResponse()`。`jwt.Events` 字面量中未填的回调按无操作处理。

自定义 `SecurityTokenValidator` 返回 principal、nil `SecurityToken`（含 typed nil）且无 error 时，按该 validator 校验失败处理（`jwt.ErrMissingSecurityToken`），继续尝试下一个 validator。

### Bearer 质询（`IncludeBearerChallenge`）

默认（`IncludeBearerChallenge = false`）质询是裸 401，不带 `WWW-Authenticate`，也不为质询查询认证结果。开启后（`Options.DPoP` 为 nil 时）401 带 RFC 6750 §3 质询头：

- 未出示 token：`WWW-Authenticate: Bearer`（RFC 6750 §3.1，无凭据不带 error）。
- 认证失败且 `IncludeErrorDetails` 为 true：`Bearer error="invalid_token"`，可识别的失败再带固定的 `error_description`：过期 `The token expired`、未生效 `The token is not valid yet`、issuer 不符 `The token issuer is invalid`、audience 不符 `The token audience is invalid`、无 `exp`（`RequireExpirationTime`）`The token has no expiration time`、类型不被接受 `The token type is not accepted`；其他失败不带描述，绝不回显 validator 的原始错误文本。
- `IncludeErrorDetails` 为 false：只有方案（`Bearer`），且质询不查询认证结果。
- 方案取 `Options.Challenge`（去首尾空白，空则 `Bearer`）；方案自带参数（含空格）时其余参数以 `, ` 追加。
- `OnChallenge` 可改写 `ErrorDescription` / `ErrorUri`，二者只随 `error` 参数输出（无 token 或 `IncludeErrorDetails` 为 false 时不输出）；含 RFC 6749 §5.2 不允许字符（允许 `%x20-21 / %x23-5B / %x5D-7E`，即不含 `"`、`\`、控制字符与非 ASCII）的值整项丢弃。
- 质询只设 `WWW-Authenticate`，不加缓存头；403 不加任何头。
- `RejectDPoPBoundBearerTokens` 命中的拒绝仍按下文"DPoP 关闭时拒绝绑定 token"输出。

开启 `IncludeBearerChallenge` 且 `IncludeErrorDetails` 为 true 时，质询会查询本请求的认证结果：先质询、未先认证的宿主会因此触发 `OnMessageReceived` 并运行 validator。

高安全档位（`ServerConfig.EnableHighSecurityProfile()`）开启时，容器物化的 `jwt.Options`（`OptionsMonitor[*jwt.Options]`）自动置 `IncludeBearerChallenge = true`（每次物化时读取档位），容器默认构造的 handler 随之生效；不经容器取选项、使用自有选项手工构造的 handler 不受影响。

### 要求过期时间（`RequireExpirationTime`）

`TokenValidationParameters.RequireExpirationTime` 默认 false，此时无 `exp` 的 token 永不过期。开启后无 `exp` 的 token 以 `jwt.ErrTokenExpirationRequired` 认证失败（触发 `OnAuthenticationFailed`），不受 `ValidateLifetime` 影响；自定义 validator 产出的 token 由 handler 兜底判定（`ValidTo()` 为零值即视为无 `exp`）。高安全档位不代开此项，建议资源服务器自行开启。

### DPoP 校验（RFC 9449）

默认关闭。开启后 handler 除 `Bearer` 外还接受 `Authorization: DPoP <access token>`，要求请求带一个由 token 绑定密钥（`cnf.jkt`）签名的 `DPoP` proof，被窃取的绑定 token 无法在别处使用。

#### 启用与构造期失败

```go
v, err := jwt.NewDPoPValidation(jwt.DPoPValidationConfig{
    Options:  dpop.Options{SigningAlgorithms: []string{"ES256"}},
    Registry: registry, // 宿主注入；内存实现须显式传 replay.NewMemoryRegistry()
})
if err != nil {
    return err // 装配期失败，早于首个请求
}
opts.DPoP = v
```

- 唯一启用来源是构造函数 `jwt.NewDPoPValidation`；不读 `ServerConfig`、不经容器注册。`Options.DPoP` 为 nil 时 handler 不识别 `DPoP` 方案；质询在未开 `IncludeBearerChallenge` 与 `RejectDPoPBoundBearerTokens` 时仍是裸 401（只多触发 `OnChallenge`），开启后分别见上文"Bearer 质询"与下文"DPoP 关闭时拒绝绑定 token"。
- `DPoPValidationConfig` 字段：`Options`（`dpop.Options`，零值字段取默认；`RequireNonce` 选择 nonce 模式）、`Registry`（`replay.Registry`，必填，无内存回退）、`NonceKeys`（`dpop.NonceKeySource`）与 `Resource`（nonce 签发面标识），二者仅 nonce 模式必填、其他模式忽略；`RequestUri`（可选，见下文 htu）；`RequireDPoP`（可选，默认 false，见下文"只接受 DPoP"）。
- 构造期检查，任一失败返回包装 `jwt.ErrInvalidDPoPConfiguration` 的错误、不返回对象：`Options.Validate()` 不过；`Registry` 为 nil；nonce 模式下 `NonceKeys` 为 nil、读取出错、密钥不合法（同 `dpop.ValidateNonceKeys`），或 `Resource` 为空。
- 不经构造函数得到的对象（如 `&jwt.DPoPValidation{}`）在请求期一律按不可用失败（500），不会按关闭态放行。

#### 只接受 DPoP（`RequireDPoP`）

默认（`RequireDPoP: false`）开启 DPoP 校验后，未绑定的 Bearer token 照常通过，资源服务器同时接受两种方案。设置 `RequireDPoP: true` 后只接受 `DPoP` 方案：

- 以 `Bearer` 方案出示的一切 token（未绑定、绑定、无效均同）与 `OnMessageReceived` 事件提供的 token，都在 token 校验之前以 `jwt.ErrDPoPRequired` 拒绝，答 401 `DPoP error="invalid_token", algs="…"`，不并列 Bearer 质询；不调用 validator、不登记 proof，响应也不暴露 token 是否有效。
- 未出示 token 时只回 `DPoP algs="…"`（一个头值）。
- `DPoP` 方案的请求照常校验（未绑定 token 以 `DPoP` 出示仍以 `ErrDPoPTokenBinding` 拒绝）。

资源服务器只服务 DPoP 客户端时建议开启：不带持有证明的 token（如签发给非 DPoP client 的未绑定 token）不再被接受，被窃取后无法在本资源上重放；无 token 质询也只引导客户端使用 DPoP。

#### 新鲜度的两种模式

- **`iat` 模式（默认）**：proof 的 `iat` 不早于 now − `ProofLifetime` − `ClockSkew`、不晚于 now + `ClockSkew`。
- **nonce 模式（`RequireNonce: true`）**：在 `iat` 检查之外，proof 须带由本资源签发、未过期的 `nonce`。nonce 无状态、自验证，签发面为 `resource-server <Resource>`，与授权服务器的 `authorization-server <issuer>` 互不接受。缺 nonce 或 nonce 不被接受时回 `use_dpop_nonce` 质询，并在 `DPoP-Nonce` 中下发新 nonce，客户端带回重签 proof 即可。nonce 只在 401 质询中下发，成功响应不带。密钥格式、多副本共享与轮换步骤与授权服务器侧相同（见 [API 契约 · 服务端 nonce](./api-contracts.md#服务端-noncerfc-9449-8)）：新密钥先作 previous 部署到全部副本，再切为 current，旧密钥在 previous 中保留至少 `NonceLifetime` + `ClockSkew`。

#### htu 推导

proof 的 `htm` 须等于请求方法，`htu` 须指向本次请求：默认取 `scheme://Host/path`（请求经 TLS 到达时 `https`，否则 `http`；路径取转义形式 `r.URL.EscapedPath()`；不读 `ServerUrls`，也不受授权服务器侧 `ServerConfig.SetDPoPExternalBaseUrl` 影响），比较时 scheme 与 host 不分大小写、省略默认端口、忽略 query 与 fragment。部署在反向代理后、客户端所见 URL 与 handler 收到的不同时，设置 `RequestUri func(*http.Request) string` 返回客户端所见的 URL。它必须返回客户端所寻址的绝对 URI（`scheme://host/path`）；返回空串或相对路径时每个 proof 都会以 `invalid_dpop_proof` 被拒。

#### 校验顺序与登记

1. 识别方案：`DPoP` 方案名大小写不敏感，后跟一个或多个空格，token 非空且不含空白；`OnMessageReceived` 事件提供的 token 视为以 Bearer 出示。二者互斥：事件已提供 token 时，handler 不读取 `Authorization` 头，`DPoP` 方案头与 proof 都不被校验，DPoP 绑定的 token 经此途径出示按"绑定 token 以 Bearer 出示"拒绝；启用 `Options.DPoP` 的宿主不应在 `OnMessageReceived` 中提供 token。
2. proof 无状态校验（`(*dpop.Verifier).VerifyForResource`：签名、`typ`、`alg`、`htm`/`htu`、`iat`、`ath`），nonce 模式下再判 nonce；仅 `DPoP` 方案的请求经过此步。

   开启 `RequireDPoP` 时，取出 token 之后、进入第 3 步之前另有一道检查：以 Bearer 出示或经事件提供的 token（它们不经过第 2 步）以 `jwt.ErrDPoPRequired` 拒绝，不进入后续步骤。
3. 既有 validator 链校验 token、既有证书绑定检查（`CertificateBindingSource`）。
4. 绑定判定：`DPoP` 方案要求 token 带 `cnf.jkt` 且等于 proof 公钥指纹；绑定 token（或 `cnf` 畸形）以 Bearer 出示一律拒绝；未开 `RequireDPoP` 时，未绑定的 Bearer token 照常通过，所带 `DPoP` 头被忽略。开启时，自定义 `SecurityTokenValidator` 产出的非内置 token 读不到 claims，按绑定失败处理。
5. 经 `Registry` 登记 proof 的 `jti`（键由 `replay.Key` 派生，限定方为 proof 公钥指纹），过期时刻取 `iat` + `ProofLifetime`、nonce 期限（nonce 模式）与 now 中较晚者再加 `ClockSkew`。同一次认证至多登记一次。

DPoP 校验与 token 校验（含证书绑定）的一切拒绝都先于登记，这些被拒请求不消耗 proof 的 `jti`；但 `OnTokenValidated` 事件在登记之后执行，被该事件拒绝（返回 error 或给出失败结果）的请求已消耗 proof 的 `jti`。核心不回收过期记录：宿主定期调用 `Registry.RemoveExpired(ctx, cutoff)`。

#### 错误与质询

认证失败以固定文本的哨兵承载（不包装底层错误文本）：`jwt.ErrDPoPProofRejected`、`jwt.ErrDPoPNonceRequired`、`jwt.ErrDPoPTokenBinding`、`jwt.ErrDPoPRequired`、`jwt.ErrDPoPMalformedAuthorization`、`jwt.ErrDPoPUnavailable`。开启时 `(*jwt.Handler).HandleChallenge` 按本请求的认证结果写出质询，只有一个 `WWW-Authenticate` 头值，带 `Cache-Control: no-store`，无响应体；唯一的例外是未开 `RequireDPoP` 时的无 token 质询，其质询头值与缓存头与 userinfo 一致：两个 `WWW-Authenticate` 头值（先 Bearer 后 DPoP），缓存头取 Bearer 结果的 `Cache-Control: no-store, no-cache, max-age=0` 与 `Pragma: no-cache`；不同于 userinfo，nonce 模式下资源端另带新签发的 `DPoP-Nonce`（签发失败改写为 500）：

| 认证结果 | 质询 |
|---|---|
| 未出示 token（未开 `RequireDPoP`） | 401 `Bearer realm="wicket", error="invalid_token"` + `DPoP algs="…"`（两个头值） |
| 未出示 token（开启 `RequireDPoP`） | 401 `DPoP algs="…"` |
| `ErrDPoPRequired`（`RequireDPoP` 下以 Bearer 或事件出示 token） | 401 `DPoP error="invalid_token", algs="…"` |
| `ErrDPoPProofRejected`（proof 缺失 / 无效 / 重放、`ath` 不符） | 401 `DPoP error="invalid_dpop_proof", algs="…"` |
| `ErrDPoPNonceRequired`（nonce 缺失 / 无效 / 过期） | 401 `DPoP error="use_dpop_nonce", error_description="DPoP proof must carry the server nonce", algs="…"` + `DPoP-Nonce` |
| `ErrDPoPMalformedAuthorization` | 400 `DPoP error="invalid_request", algs="…"` |
| `ErrDPoPUnavailable`（登记端口故障、nonce 密钥源故障、非构造对象） | 500，无 `WWW-Authenticate` |
| 其余失败（`ErrDPoPTokenBinding`、证书不符、token 无效 / 过期、无可用 validator、事件给出的失败） | 401 `DPoP error="invalid_token", algs="…"` |

`algs` 为 `Options.SigningAlgorithms`（空则取默认算法列表）。nonce 模式下每个 401 质询（含无 token 的并列质询）都带新签发的 `DPoP-Nonce`，签发失败改写为 500。不可用时日志只记最内层错误的类型。质询在 handler 内调用本请求已记忆的认证结果，不会二次登记。浏览器端 JavaScript 读取 `DPoP-Nonce` 需宿主在 CORS 层暴露该头。

### DPoP 关闭时拒绝绑定 token（`RejectDPoPBoundBearerTokens`）

`Options.DPoP` 为 nil 时 handler 不识别 `DPoP` 方案，默认会把带 `cnf.jkt` 的 DPoP 绑定 token 当作普通 Bearer token 放行，被窃取的绑定 token 在这类资源服务器上失去保护。设置 `RejectDPoPBoundBearerTokens = true` 后：

- validator 校验通过（且证书绑定检查通过）后，token 带 `cnf.jkt`、`cnf` 畸形或读不到（含自定义 `SecurityTokenValidator` 产出的非内置 token，按 fail closed 处理）时，以 `jwt.ErrDPoPTokenBinding` 拒绝，答 401 `Bearer realm="wicket", error="invalid_token"`，带 `Cache-Control: no-store, no-cache, max-age=0` 与 `Pragma: no-cache`，与 userinfo 在 DPoP 关闭时的拒绝一致；日志只记固定原因文本，不记 token。
- 未绑定或仅 `x5t#S256` 绑定的 token 照常通过（证书绑定检查照旧）；无 token 与其他失败仍是默认质询（裸 401，开启 `IncludeBearerChallenge` 时为 Bearer 质询）。
- `OnChallenge` 先于上述拒绝触发；事件调用 `HandleResponse()` 时 handler 不写响应。
- `Options.DPoP` 已设置时本开关不产生额外效果（DPoP 校验本已拒绝以 Bearer 出示的绑定 token）。

安全前提：此开关只拒绝绑定 token，不提供 DPoP 的持有证明；资源服务器要接受 DPoP 客户端，应开启 `Options.DPoP`（并视情况开启 `RequireDPoP`）。授权服务器会签发 DPoP 绑定 token、而资源服务器暂不启用 DPoP 校验时，建议开启本开关。

---

## Apple（OIDC 令牌验证）

Apple 集成通过 `oidcverify` 包实现，用于验证 Apple Sign In 签发的 ID Token。

### 提供者预设

```go
cfg := oidcverify.AppleConfig("your-apple-client-id")
// 等价于：
// ProviderConfig{
//     Issuers:   []string{"https://appleid.apple.com"},
//     JWKSURI:   "https://appleid.apple.com/auth/keys",
//     Audiences: []string{"your-apple-client-id"},
//     ClockSkew: 5 * time.Minute,
// }
```

### 使用方式

```go
verifier, err := oidcverify.NewVerifier(ctx, oidcverify.AppleConfig(clientID), clock)
if err != nil {
    // 处理初始化错误
}

// 验证 ID Token
token, err := verifier.Verify(ctx, idTokenString)
if err != nil {
    // 验证失败
}

// 带 Nonce 验证（防重放）
token, err := verifier.VerifyWithNonce(ctx, idTokenString, expectedNonce)

// 返回结果
token.Subject       // 用户唯一标识
token.Email         // 邮箱
token.EmailVerified // 邮箱是否已验证
token.Issuer        // 发行者
token.Audience      // 受众列表
```

---

## Google（OIDC 令牌验证）

同样可通过 `oidcverify` 验证 Google 签发的 ID Token：

```go
cfg := oidcverify.GoogleConfig("client-id-1", "client-id-2") // 支持多受众
// 等价于：
// ProviderConfig{
//     Issuers:   []string{"https://accounts.google.com", "accounts.google.com"},
//     JWKSURI:   "https://www.googleapis.com/oauth2/v3/certs",
//     Audiences: []string{"client-id-1", "client-id-2"},
//     ClockSkew: 5 * time.Minute,
// }
```

注意 Google 接受两种 Issuer 格式（带/不带 `https://` 前缀）。

---

## 自定义 OIDC 提供者

对于任何标准 OIDC 提供者，可直接构造 `ProviderConfig`：

```go
cfg := oidcverify.ProviderConfig{
    Issuer:    "https://your-idp.example.com",
    JWKSURI:   "https://your-idp.example.com/.well-known/jwks.json",
    Audience:  "your-client-id",
    ClockSkew: 2 * time.Minute,
}

verifier, err := oidcverify.NewVerifier(ctx, cfg, clock)
```

### ProviderConfig 字段

| 字段 | 类型 | 说明 |
|------|------|------|
| `Issuer` | `string` | 单一发行者；`Issuers` 非空时被忽略且不校验，二者只设其一 |
| `Issuers` | `[]string` | 多发行者（任一匹配即通过）；非空时优先，`Issuer` 被忽略且不校验，二者只设其一 |
| `JWKSURI` | `string` | JWKS 端点 URL |
| `Audience` | `string` | 单一受众；`Audiences` 非空时被忽略且不校验，二者只设其一 |
| `Audiences` | `[]string` | 接受的受众，令牌至少要有其中一个；非空时优先，`Audience` 被忽略且不校验，二者只设其一 |
| `TrustedAudiences` | `[]string` | 令牌除上述受众外还可以带的受众；只有它们不够。令牌带有两处都没列的受众时以 `ErrInvalidAudience` 失败 |
| `ClockSkew` | `time.Duration` | 时钟偏差容忍（默认 5 分钟） |
| `NonceRequired` | `bool` | 是否强制 Nonce 验证 |

**构造期校验：** `NewVerifier` 在构造时校验生效的发行者与受众列表（`Issuers` 非空时取 `Issuers`，否则取非空的 `Issuer`；受众同理），违反任一条即返回错误、不创建验证器（错误信息均以 `oidcverify: ` 开头）：

- 至少配置一个发行者（否则 `at least one issuer must be configured`）；
- 至少配置一个受众（否则 `at least one audience must be configured`）；
- 每个条目去除首尾空白后不得为空（否则 `issuer entries must not be empty (index N)` / `audience entries must not be empty (index N)`）；
- 每个条目不得带首尾空白（否则 `issuer entries must not have leading or trailing whitespace (index N)` / `audience entries must not have leading or trailing whitespace (index N)`）；
- `JWKSURI` 须能解析且带方案，`http`/`https` 地址须带主机或端口；
- 时钟不得为 nil；
- `ClockSkew` 不得为负；
- `TrustedAudiences` 的条目不得为空或带首尾空白。

上述规则只校验、不改写：带首尾空白的值不会被自动裁剪，须由调用方传入规范值。

### JWKS 缓存

验证器在后台每 15 分钟刷新一次 JWKS，不看提供者的缓存头。提供者撤下的密钥最迟约 15 分钟后不再被接受。刷新失败时继续使用已取得的密钥，直到下一次刷新成功，因此提供者长时间无法访问时，撤下的密钥会一直可用；需要立即停用时，请重启进程或重建验证器。进程被挂起后，恢复时的第一次验证会先刷新，最多等 2 秒；这次刷新失败时，约 15 分钟后再试。

**刷新失败没有任何通知，本包也不写日志。** 已有密钥可用时刷新失败仍无通知；只有因此无法判断令牌时才返回 `ErrKeysUnavailable`。请自行监测从本机能否访问 JWKS 地址。重启或重建验证器后若仍访问不到，该提供者的登录会全部失败，直到恢复。

令牌的 `kid` 不在已取得的密钥中时，验证器立即刷新一次，同时到达的登录共用这次结果。这种刷新每分钟最多一次，所以提供者不预先公布就换钥时，新令牌通常最长有 1 分钟被拒绝；提供者先用新密钥签发、稍后才公布时，最长约 2 分钟。

令牌没有 `kid` 时，只有恰好一把密钥可用于 RS256 验签才会验证（加密用途或其他算法的密钥不计，这比 OIDC Core §10.1 宽松），否则以 `ErrKeyNotFound` 失败。

JWKS 中类型未知或无法解析的单个密钥不影响其余密钥（RFC 7517 §5）；token 指名这样的密钥时验证失败。

### 生命周期

传给 `NewVerifier` 的 `ctx` 只约束构造过程，之后取消它不影响验证器。验证器持有后台刷新 goroutine：与进程同寿命时无需处理；提前弃用时须关闭：

```go
if closer, ok := verifier.(io.Closer); ok {
    _ = closer.Close()
}
```

关闭后进行中与后续的 `Verify` 均以 `oidcverify.ErrVerifierClosed` 失败。

### 错误类别

按下表的次序判断：

| 次序 | 判断 | 含义 | 建议的回应 |
|---|---|---|---|
| 1 | `ErrVerifierClosed` | 宿主自己关闭了验证器 | 500，查生命周期 |
| 2 | `ErrKeysUnavailable` | 取不到提供者的密钥，或没有一把能用；令牌未经判断 | 503，稍后重试；按持续时间或比例告警 |
| 3 | `context.Canceled`、`context.DeadlineExceeded` | 本次请求已取消或超时 | 按宿主惯例。连续出现时也要查提供者：时限短于 10 秒的请求，在提供者挂起时先得到这一种 |
| 4 | 其余，包括 `ErrKeyNotFound` | 令牌无效 | 401 |

- `ErrKeysUnavailable` 同时满足 `ErrKeyNotFound`，`ErrTokenNotYetValid`（`nbf` 或 `iat` 在未来）同时满足 `ErrTokenExpired`，所以要先判断前者，否则永远看不到它们。`ErrKeysUnavailable` 也要先于 context 的错误，因为抓取自身超时的错误里可能也有 `context.DeadlineExceeded`。
- 不要见到一次 `ErrKeysUnavailable` 就告警：提供者答错一次之后，带假 `kid` 的令牌能让它持续到一分钟的冷却期结束，已有密钥的登录不受影响。
- 提供者刚换钥的一分钟内，新令牌可能得到只有 `ErrKeyNotFound` 的错误。
- 错误文本不含 `JWKSURI` 及其重定向地址的用户信息与查询串，但仍有主机与路径，所以不要把秘密写在路径里。地址写错时只留方案，或藏起路径中 `@` 之前的部分；但用户信息里有未转义的 `/`、`?` 或 `#`，以致其中一段恰好成为合法的主机、端口或路径时，那一段仍会显示。宿主换掉 `http.DefaultTransport` 后，自己的传输写进错误的内容由宿主负责。用 `errors.As` 取出的底层错误（如 `*url.Error`）可能带有这些内容，不要直接打印。

### 令牌类型

提供者往往用同一组密钥签发多种令牌。验证器拒绝 `typ` 以 `+jwt` 结尾的令牌（如注销令牌 `logout+jwt`、访问令牌 `at+jwt`），`id_token+jwt` 除外；比较时不分大小写，`application/` 前缀可有可无。没标类型但带注销事件的令牌同样拒绝。头里有 `crit` 时一律拒绝，不论它的值，因为验证器不支持任何扩展。以上均以 `ErrMalformedToken` 失败。

没有标明类型的访问令牌无法识别。例如 Microsoft Entra 的 v2.0 访问令牌，`typ` 是 `JWT`，`aud` 是 API 的客户端标识；前后端共用一个应用登记时，它可能通过验证。请使用 `VerifyWithNonce`。验证器不检查 `azp`。

### 升级前检查 ID Token

新版本会拒绝带有陌生受众、`+jwt` 类型或 `crit` 的令牌。请先在**现有版本**上调用下面的函数，只记录它的返回值，**不要记录令牌本身或其他声明**，直到覆盖每个客户端和每种登录方式：

```go
// 只在 Verify 成功之后调用。返回未列出的受众、头部里 typ 的原文和有没有 crit。
func reviewIDToken(idToken string, token *oidcverify.VerifiedToken, audiences []string) (extra []string, typ string, crit bool) {
	for _, aud := range token.Audience {
		if !slices.Contains(audiences, aud) {
			extra = append(extra, aud)
		}
	}
	segment, _, _ := strings.Cut(idToken, ".")
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return extra, "", false
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(raw, &header); err != nil {
		return extra, "", false
	}
	_, crit = header["crit"]
	return extra, string(header["typ"]), crit
}
```

`extra` 不为空时，确认可信后填入 `TrustedAudiences`，与升级同时上线；不要填进 `Audiences`，否则只发给它们的令牌也会被接受。自建 Keycloak 最容易遇到：客户端或其 client scope 配了受众映射器，并且写入 ID Token；也可以在 Keycloak 里关掉写入。`typ` 以 `+jwt` 结尾且不是 `id_token+jwt`，或 `crit` 为 true 时，须请提供者去掉。

内容不是一个 JSON 对象的令牌升级后也会被拒绝，例如内容是另一个令牌，头里通常有 `cty: JWT`。函数看不出这一种；查过的提供者都不这样签发 ID Token。

### 时间声明与 Nonce

- `exp` 与 `iat` 必须存在（OIDC Core §2），缺任一个以 `ErrMalformedToken` 失败。
- `VerifyWithNonce` 的期望 nonce 为空时以 `ErrMissingNonce` 失败，不会退化为不比对；nonce 不符的错误文本不含期望值。
- `NonceRequired` 配合 `Verify` 只检查 token 带有 nonce，不比对其值；防重放须用 `VerifyWithNonce`。

> 本地验签（`oidcverify`）与服务端交换（`wechatverify` / `phoneverify`）是两类不同机制，选用依据见下文[本地验签 vs 服务端交换](#本地验签-vs-服务端交换)。

---

## 本地验签 vs 服务端交换

wicket 提供两类「后端直调验证能力」，机制不同，适用场景也不同。两者都不参与 Web 授权码流（无 handler、无 cookie、无重定向），都由业务后端直接调用。

| 维度 | 本地验签（`oidcverify`） | 服务端交换（`wechatverify` / `phoneverify`） |
|------|------|------|
| 凭据形态 | 自包含且带签名的 ID Token | 不透明短时凭据（授权 code / 认证 token） |
| 验证方式 | 用 JWKS 公钥在本地验签 + 校验 `iss`/`aud`/`exp` | 携本方凭据向厂商发一次请求换取结果 |
| 每次验证是否出网 | 否（仅 JWKS 首取与定期刷新出网） | 是（每次验证一次往返） |
| 厂商可用性影响 | 弱：JWKS 已缓存时厂商故障不阻断验证 | 强：厂商不可用即无法验证，须 fail-closed |
| 延迟 | 微秒级（本地密码学运算） | 网络往返级 |
| 本方需持有的机密 | 无（只需公钥） | 有（应用密钥 / 访问密钥），故有脱敏要求 |
| 时钟依赖 | 有：须注入 `Clock` 校验 `exp`/`iat` | 无：时效由厂商侧判定 |
| 频率限制 | 无 | 有：受厂商 QPS 与配额约束，`ErrRetryable` 是常规分支 |
| 可离线重放校验 | 可（同一 token 可反复验证） | 不可（凭据一般一次性，重复交换即失败） |

**选用依据**：凭据是签名 JWT（Apple / Google / 标准 OIDC 提供者）→ 用 `oidcverify`，无谓的出网只会把厂商故障变成自己的故障。凭据是厂商私有的不透明串（微信授权 code、一键登录 token）→ 只能走服务端交换，因为除厂商外无人能解读它。

**两类共同的姿态**：验证失败一律 fail-closed；未配置凭据在**构造期**即失败（`ErrUnavailable`），而不是推迟到第一次验证。

---

## 后端直调验证能力 — 微信（服务端交换）

与上文的 Web 授权码流不同，本能力**不参与** scheme / cookie / challenge-callback 生命周期：它是业务后端直接调用的一个包，没有 handler、没有中间件、没有重定向。App 端拿到的授权 code 交由后端换取跨应用稳定的用户标识，appsecret 只保留在 wicket 消费方一侧，不必分发到每个业务系统。

### 基本信息

| 项 | 值 |
|------|------|
| 包路径 | `github.com/gonewx/wicket/wechatverify` |
| 交换端点 | `GET https://api.weixin.qq.com/sns/oauth2/access_token`（`DefaultEndpoint`） |
| 续期端点 | `GET https://api.weixin.qq.com/sns/oauth2/refresh_token`（`DefaultRefreshEndpoint`） |
| 用户资料端点 | `GET https://api.weixin.qq.com/sns/userinfo`（`DefaultUserInfoEndpoint`） |
| 依赖 | 零第三方依赖（仅 Go 标准库：`net/http`、`net/url`、`encoding/json`、`context`、`io`、`errors` 等） |
| 接口 | `Verifier.Verify(ctx, code) (*VerifiedIdentity, error)`（`NewVerifier`）；`Client` 嵌入 `Verifier` 并增加 `Refresh(ctx, refreshToken) (*RefreshedToken, error)` 与 `UserInfo(ctx, accessToken, openid) (*UserProfile, error)`（`NewClient`） |

`NewVerifier` 与 `NewClient` 做同一套校验、返回同一具体类型，`NewVerifier` 的返回值也满足 `Client`（可做类型断言）。`Verifier` 接口本身不加方法，调用方自写的实现与测试替身无需改动。

> 该端点属于**移动应用**微信登录。小程序的 `code2Session` 是另一套产品与响应形状，本能力不使用它。

### 配置选项（`wechatverify.Config`）

| 字段 | 类型 | 说明 |
|------|------|------|
| `AppID` | `string` | 移动应用标识。**必填**，缺失时 `NewVerifier` / `NewClient` 返回 `ErrUnavailable` |
| `AppSecret` | `string` | 应用密钥。**必填**，同上；且长度**不少于 16 字节**，过短时 `NewVerifier` / `NewClient` 返回 `ErrUnavailable`（错误文本不含密钥）。过短的密钥会让脱敏把无关错误文本撕碎，被替换的位置本身也构成反推密钥的侧信道 |
| `Endpoint` | `string` | 覆盖默认交换端点；留空取 `DefaultEndpoint` |
| `RefreshEndpoint` | `string` | 覆盖默认续期端点；留空取 `DefaultRefreshEndpoint` |
| `UserInfoEndpoint` | `string` | 覆盖默认用户资料端点；留空取 `DefaultUserInfoEndpoint` |
| `HTTPClient` | `*http.Client` | 覆盖内建客户端；留空时按 `Timeout` 构造。跳转一律不跟随，`CheckRedirect` 不起作用。构造时复制，之后对它的修改不生效 |
| `Timeout` | `time.Duration` | 内建客户端超时（默认 10 秒），提供 `HTTPClient` 时忽略 |

三个端点都在构造期校验（须为 `http`/`https`、带主机、不带 query），任一非法即返回 `ErrUnavailable`。三个调用共用同一个 HTTP 客户端（一律不跟随重定向）。

### 身份投影与降级标注

```go
type VerifiedIdentity struct {
    Subject       string        // UnionID 优先，缺失时回落 OpenID
    SubjectSource SubjectSource // "unionid" 或 "openid"
    UnionID       string        // 原始值，可能为空
    OpenID        string        // 原始值，成功时必非空
    Scope         string        // 授权 scope，原样透传
    AccessToken   string        // 交换得到的 access_token，调用 UserInfo 时使用；厂商未返回时为空（Verify 不因此判失败）
    RefreshToken  string        // 用于 Refresh 续期
    ExpiresAt     time.Time     // access_token 的绝对过期时间
}
```

`ExpiresAt` = 收到响应的时刻 + `expires_in` 秒。`expires_in` 接受 JSON 整数或内容为严格十进制整数的字符串（如 `"7200"`），只采纳 1..`math.MaxInt32`；缺失、`null`、小数、`0`、负数、补零、对象、越界等一律视为未知，`ExpiresAt` 取零值（`ExpiresAt.IsZero()`），**不判失败**。

`UnionID` 仅在该应用已获得用户信息授权、且账号已绑定开放平台账号时返回，**缺失属正常场景而非错误**。此时 `Subject` 回落到 `OpenID`，`SubjectSource` 标注为 `SubjectFromOpenID`——这是一个**降级标识**：该标识只在本应用内稳定，跨应用不可用。消费方应据此决定是否接受该次登录、或引导用户完成绑定。

### 错误类别

五个 sentinel 用 `errors.Is` 判别；厂商原始返回码用 `errors.As` 取 `*VendorError` 详情。

| Sentinel | 触发条件 |
|------|------|
| `ErrMisconfigured` | 厂商拒绝**本方**应用标识或密钥：40013（AppID 无效）、40125（AppSecret 无效）、40001（凭据不匹配）。用户的 code 没有问题，需运维介入。此类错误**同时满足** `ErrInvalidCredential`，只判后者的旧代码行为不变 |
| `ErrInvalidCredential` | code 已使用 / 无效 / 过期、缺少 code、上述配置类码，**以及任何无法识别的非零返回码** |
| `ErrRetryable` | 传输失败、上游 5xx、服务繁忙、频率超限 |
| `ErrMalformedResponse` | 响应体无法解码（且无法从中读出非零返回码）、返回码为 0 但缺少标识、非预期的 4xx 状态 |
| `ErrUnavailable` | 未配置 `AppID` 或 `AppSecret`；`AppSecret` 短于 16 字节；`Endpoint` 形态非法；请求无法构造 |

`*VendorError` 的 `Unwrap` 签名为 `Unwrap() []error`：配置类码同时展开为 `ErrMisconfigured` 与 `ErrInvalidCredential`。因此 `errors.Unwrap(vendorErr)` 返回 `nil`，判别请一律用 `errors.Is` / `errors.As`。

**返回码形态容忍**：`errcode` 接受 JSON 整数与内容为严格十进制整数的 JSON 字符串（如 `"40029"`），`null` 视同缺省；小数、指数、溢出值、空串、带符号或补零的零、对象、数组等一律使响应判为 `ErrMalformedResponse`——只有精确的 `0` 或 `"0"` 才会进入成功路径。`expires_in`（见上文「身份投影」）与 `sex`（见下文「续期与用户资料」）这类仅作信息用途的整数字段已被容忍，读不懂时取 0 而不会使解码失败；其他字段类型漂移（如 `"openid":42`、`"scope":7200`）导致整体解码失败时，会再单独读取 `errcode` / `errmsg`：读出非零码仍按厂商码分类返回 `*VendorError`（`errmsg` 不是字符串时 `Msg` 为空），否则判 `ErrMalformedResponse`，**不会签发身份**。

`Refresh` 与 `UserInfo` 的分类与 `Verify` 完全一致（同一套状态分类、返回码形态容忍、回退读取与 `context` sentinel 保留）。与令牌相关的返回码 40003（openid 无效）、40030（refresh_token 无效）、42001（access_token 过期）、42002（refresh_token 过期）均归入 `ErrInvalidCredential`。

`ErrRetryable` 另覆盖 HTTP 429 / 408——网关级限流与超时与厂商侧 45011 / -1 是同一类瞬时条件。

`context` 取消与超时**不归入上述任何类别**，而是保留原 sentinel：`ctx` 被取消时错误满足 `errors.Is(err, context.Canceled)`（此时重试与调用方的意图相悖）；deadline 到期时同时满足 `context.DeadlineExceeded` 与 `ErrRetryable`。

无法识别的返回码归入 `ErrInvalidCredential` 是**刻意的收紧默认**：把一个读不懂的响应当成可重试条件，可能把一次拒绝重试成一次意外放行。

### appsecret 与 code 不外泄

密钥与用户的一次性授权 code 都随请求 query 传输，因此包内所有对外文本都经过脱敏：错误信息、`Config.String()`、验证器的 `%v` 输出中密钥一律显示为 `[REDACTED]`；每次 `Verify` 的错误文本（含 `VendorError.Msg`）还会把**当次 code** 一并替换为 `[REDACTED]`——code 在有效期内可被重放，泄漏到日志与泄漏密钥同样危险。脱敏同时匹配两者的**原始形态与 query 编码形态**——传输失败返回的 `*url.Error` 内嵌的是编码后的 URL，只匹配原文会让它整条漏过。脱敏先在原文中找出所有模式的全部匹配区间：密钥的区间无条件保留，与密钥区间重叠的 code 匹配一律丢弃（完全落在密钥内的部分本已被密钥占位符覆盖），其余相互重叠或相邻的区间合并，再单遍输出、每个合并区间写一个占位符。这样 code 既不能吃掉密钥的一部分而让其余部分以明文留下，也不能借"猜中密钥边界字节时占位符位置随之变化"逐字符确认密钥——密钥占位符的位置与 code 无关；已写入的占位符也不会被二次改写；先脱敏后截断，截断边界不会留下半截密钥或 code。

code 不做长度校验：极短的 code 只会撕碎该次请求自身的错误文本；密钥区间优先、重叠的 code 匹配丢弃，保证密钥的任何部分都不会因此外泄，也不能借此逐字符猜测密钥（若 code 本身包含完整密钥，输出仍可能因猜中与否而不同，但这要求调用方已掌握整段密钥，不构成反推途径）。代价是：文本中 code 与密钥直接粘连（URL 中两者以 `&…=` 隔开，不会出现）时，code 与密钥重叠之外的部分可能可见。

`Config` 另实现了 `GoString()`、`fmt.Formatter`、`json.Marshaler` 与 `slog.LogValuer`，因此 `%#v`、`%d` 等其他动词、`json.Marshal(cfg)` 与结构化日志记录 `cfg` 输出的同样是 `[REDACTED]`；反序列化方向未做改动，配置仍可从 JSON 读入。

本包**不写任何日志**。消费方在调用侧记日志时请注意：拿不到密钥的是**错误值**，而持有 `Config` 的是你自己——记录 `Config` 本身是安全的（已脱敏），但把 `AppSecret` 字段单独取出来打印不在本包的保护范围内。

这种保护有例外，下列做法会输出密钥原文，请避免：

- 用 `%p` 打印 `Config`，或把 `Config`（含指针、切片、map 中的）误交给 `%w`；
- 用 `fmt` 或 `slog` 的文本处理器输出把 `Config` 放在**未导出字段**里的结构体；
- 以它为底层类型另定义类型（如 `type X wechatverify.Config`）后输出；
- 用 `encoding/xml` 等 `encoding/json` 以外的编码器输出。

验证器不受 `fmt` 各项的影响。

结构体**嵌入** `Config` 又自带 `String()` 或 `Error()` 时，`fmt` 会改用 `Config` 的格式化方法，输出配置内容（已脱敏）而不是你的文字，错误原因可能因此丢失。请改为具名字段，或让你的类型自己实现 `Format`：

```go
func (e loginError) Format(f fmt.State, verb rune) {
	fmt.Fprintf(f, fmt.FormatString(f, verb), e.Error())
}
```

**厂商错误消息（`VendorError.Msg`）同样经过脱敏后才保留**——厂商预期不会回显密钥，但该文本会到达调用方，包内所有此类路径一律脱敏而非信任。

**令牌同样不外泄**：`Refresh` 的错误文本（含 `VendorError.Msg`）会把传入的 refresh_token 与密钥替换为 `[REDACTED]`，`UserInfo` 则替换传入的 access_token 与密钥；同样匹配原文与 query 编码形态，先脱敏后截断。令牌与密钥一样属于**受保护值**：其匹配区间无条件保留，与其他受保护值重叠或相邻时合并为一个占位符，不会因重叠被丢弃而让一部分以明文留下。

响应体无法解码、需要在错误中回显时，若响应体含子串 `access_token` 或 `refresh_token`，**不回显响应体**，只给固定说明 `response body withheld: it may carry a token`——解码失败时读不出令牌值，无法按值脱敏，按键名整体不回显是唯一确定不漏的做法；否则照旧回显脱敏后截断到 256 字节的响应体。三个调用一致。

`VerifiedIdentity` 与 `RefreshedToken` 实现了 `String()`、`GoString()`、`LogValue()` 与 `fmt.Formatter`：令牌字段非空时显示 `[REDACTED]`、为空时显示空串。**直接**格式化或记录这两个类型的值时（`%v` / `%+v` / `%#v` / `%s` 及其他动词、指向它们的指针、切片中的元素，或作为 `slog` 属性值），输出不含令牌原文。**`json.Marshal` 刻意未覆盖、输出令牌原文**——JSON 是调用方保管令牌的通道。

这一保护不覆盖嵌套在调用方自己结构体中的情形，请注意：

- `slog` 的 JSON handler 对调用方结构体做 JSON 编码，嵌入或作为字段的 `VerifiedIdentity` / `RefreshedToken` 会以令牌原文输出（`MarshalJSON` 未覆盖）；
- `fmt` 通过反射打印调用方结构体的**未导出字段**时不调用 `Format` / `String`，其中的令牌同样以原文输出。

记录这类外层结构体之前请自行剔除令牌字段。

### 集成示例

```go
verifier, err := wechatverify.NewVerifier(wechatverify.Config{
    AppID:     os.Getenv("WECHAT_APP_ID"),
    AppSecret: os.Getenv("WECHAT_APP_SECRET"),
})
if err != nil {
    // 未配置凭据：维持关闭姿态，对外返回 503
    return nil, err
}

identity, err := verifier.Verify(ctx, code)
switch {
case err == nil:
    if identity.SubjectSource == wechatverify.SubjectFromOpenID {
        // 跨应用标识不可用，按业务策略处理
    }
    return lookupOrCreateUser(identity.Subject)
case errors.Is(err, wechatverify.ErrMisconfigured):
    // 本方 AppID / AppSecret 被厂商拒绝：告警运维，对用户返回 503
    // 必须排在 ErrInvalidCredential 之前——配置类错误同时满足后者
    return nil, status503(err)
case errors.Is(err, wechatverify.ErrInvalidCredential):
    return nil, status401(err)
case errors.Is(err, wechatverify.ErrRetryable):
    return nil, status503(err)
default:
    return nil, status502(err)
}
```

### 续期与用户资料

```go
client, err := wechatverify.NewClient(cfg) // 校验同 NewVerifier

token, err := client.Refresh(ctx, identity.RefreshToken)
// openid 用调用方从 Verify 保存下来的值：RefreshedToken.OpenID 可能为空
profile, err := client.UserInfo(ctx, token.AccessToken, identity.OpenID)
```

- `Refresh(ctx, refreshToken)` 以 `appid`、`grant_type=refresh_token`、`refresh_token` 调续期端点（**不发送密钥**）。`refreshToken` 为空时不发请求，直接返回 `ErrInvalidCredential`；返回码为 0 但缺少 access_token 时返回 `ErrMalformedResponse`。
- `UserInfo(ctx, accessToken, openid)` 以 `access_token`、`openid` 调用户资料端点。任一入参为空时不发请求，返回 `ErrInvalidCredential`；响应缺少 `openid` 或与请求值不同，返回 `ErrMalformedResponse`——资料只归属于所请求的用户。

```go
type RefreshedToken struct {
    AccessToken  string    // 续期后的 access_token，成功时必非空
    RefreshToken string    // 下次续期用的 refresh_token；非空时替换手中旧值，为空（厂商未返回）时保留旧值
    ExpiresAt    time.Time // 语义同 VerifiedIdentity.ExpiresAt
    OpenID       string    // Refresh 不要求该字段，可能为空
    Scope        string
}

type UserProfile struct {
    OpenID     string   // 必等于请求的 openid
    UnionID    string   // 未绑定开放平台时为空
    Nickname   string
    Sex        int      // 按文档 1 男、2 女、0 未知；数字或整数字符串皆可，读不懂取 0
    Province   string
    City       string
    Country    string
    HeadImgURL string
    Privilege  []string
}
```

**续期流程**：

1. 用 `VerifiedIdentity.ExpiresAt`（或 `RefreshedToken.ExpiresAt`）判断 access_token 是否将要过期；`UserInfo` 返回 42001（access_token 过期，`ErrInvalidCredential`）也是信号。
2. 调 `Refresh` 换取新的 access_token；返回的 `RefreshToken` 非空时用它替换旧值，为空时保留旧值，否则会失去续期能力。
3. `Refresh` 返回 `ErrInvalidCredential`（如 42002 refresh_token 过期、40030 refresh_token 无效）时，续期已不可能，应引导用户**重新授权**并重新走 `Verify`。

**令牌由调用方保管**：本包不存储、不缓存、不持久化令牌，也**不做自动续期**，不写任何日志。令牌的存放位置、加密与生命周期由消费方决定；`json.Marshal` 输出的是令牌原文，正是为此准备的通道。

> 续期与用户资料的字段按微信公开文档的已知形态编写，**真实响应形态待 DW-244 的 M0 联调确认**。

### DI 装配

容器只注册 `*wechatverify.Config` 作为配置扩展点，**不注册 `Verifier` 单例**——空配置构造必然失败。消费方在自己的组合根用实配置调 `NewVerifier`；需要 `Refresh` / `UserInfo` 时改调 `NewClient`。两个构造函数做同一套校验，校验不通过时同样返回 `ErrUnavailable`。

该扩展点是发给所有 scope 的**同一个共享指针**，且是**启动期扩展点**：请在容器装配阶段、任何 scope 开始服务之前写入。请求在途时写入会与每一个读取方竞争；此时把某个凭据置空，会让下一次构造转为 `ErrUnavailable`——能力被静默关闭，而链路上没有任何失败可供解释。

### 资质状态

微信开放平台真实凭据尚未申请到位，当前验证覆盖到 stub 对拍与「未配置凭据即不可用」语义；交换、续期与用户资料三个调用的真实响应形态留待 DW-244 的 M0 联调确认。

> 若你的凭据是签名 ID Token 而非授权 code，应改用[本地验签](#自定义-oidc-提供者)；两类机制的对照见[本地验签 vs 服务端交换](#本地验签-vs-服务端交换)。

---

## 后端直调验证能力 — 一键登录（号码认证服务端交换）

与微信能力同族：业务后端直调，无 handler、无中间件、无重定向。App 端经厂商移动 SDK 拿到号码认证 token，交由后端换取手机号；账号访问密钥与它驱动的请求签名集中在 wicket 一处，不必分发到每个业务系统。

### 基本信息

| 项 | 值 |
|------|------|
| 包路径 | `github.com/gonewx/wicket/phoneverify` |
| 端点 | `https://dypnsapi.aliyuncs.com`（`DefaultEndpoint`） |
| 操作 | `GetMobile`（`Version=2017-05-25`） |
| 依赖 | `github.com/aliyun/alibaba-cloud-sdk-go`（仅 `services/dypnsapi` 与 `sdk/errors`） |
| 接口 | `Verifier.Verify(ctx, token) (*VerifiedPhone, error)` |

### 配置选项（`phoneverify.PhoneAuthConfig`）

| 字段 | 类型 | 说明 |
|------|------|------|
| `AppKey` | `string` | 控制台认证方案标识。**必填**，缺失时 `NewVerifier` 返回 `ErrUnavailable` |
| `AccessKeyID` | `string` | 账号访问标识。**必填**，同上 |
| `AccessKeySecret` | `string` | 签名密钥。**必填**，同上 |
| `RegionID` | `string` | 签名所用地域；留空取 `DefaultRegionID`（`cn-hangzhou`） |
| `Endpoint` | `string` | 完整 URL 形态的端点覆盖；留空取 `DefaultEndpoint` |
| `Timeout` | `time.Duration` | 单次交换的传输层超时；≤ 0 时取默认 10 秒 |

> `AppKey` **不随请求发出**——`GetMobile` 没有该参数，它标识的是移动端 SDK 那一侧的认证方案。此处仍要求必填，是为了让「身份配置不完整」的部署被整体拒绝，而不是等到恰好被校验的那一部分才失败。

### 成功结果

```go
type VerifiedPhone struct {
    Mobile    string // 验证通过的手机号，成功时必非空
    RequestID string // 厂商请求标识，供对账与工单排查
}
```

手机号**原样透传**，本包不做任何格式转换。

### 错误类别

四个 sentinel 用 `errors.Is` 判别；厂商原始返回码、消息、请求标识与 HTTP 状态用 `errors.As` 取 `*VendorError` 详情。

| Sentinel | 触发条件 |
|------|------|
| `ErrInvalidCredential` | `isv.TOKEN_INVALID`、`isv.TOKEN_UNAUTHORIZED_USED`、`InvalidBizToken.Expired`、`InvalidBizToken.Check`、`GET_MOBILE_FAILED`，**以及任何无法识别的非 `OK` 返回码**（未识别码若随失败 HTTP 状态到达，先按状态兜底：5xx / 429 / 408 判 `ErrRetryable`，其余仍归本类） |
| `ErrRetryable` | `isp.QPS_LIMIT`、`isv.BUSINESS_LIMIT_CONTROL`、`isp.SYSTEM_ERROR`、`isp.UNKNOWN`、HTTP 5xx / 429 / 408、传输失败、SDK 超时 |
| `ErrMalformedResponse` | 响应体无法解码；返回码为 `OK` 但缺手机号；重定向（一律不跟随）；响应体超过 1 MiB（状态为 5xx / 429 / 408 时归 `ErrRetryable`） |
| `ErrUnavailable` | 未配置 `AppKey` / `AccessKeyID` / `AccessKeySecret`；`Endpoint` 形态非法；请求无法构造；**以及本方配置类厂商码**：`isv.RAM_PERMISSION_DENY`、`isv.FORBIDDEN_ACTION`、`isv.PRODUCT_UNSUBSCRIBE`、`isv.VERIFY_SCHEME_NOT_EXIST`、`SignatureDoesNotMatch`、`IncompleteSignature` |

若你替换了 `http.DefaultTransport`，而它自己在内部跟随重定向，本包无法察觉，请不要这样配置。

**配置类厂商码为何归 `ErrUnavailable` 而非 `ErrInvalidCredential`**：这些码说的是「本方凭据、权限或开通状态有问题」，与「用户的 token 无效」是两回事。归入前者会让消费方对着一个完全正常的用户返回 401，把一次运维故障藏在用户身上；归入 `ErrUnavailable` 仍然 fail-closed（无人被放行），但指对了原因。微信能力对同类码的处理是新增 `ErrMisconfigured` 并**同时满足** `ErrInvalidCredential`（兼容既有判定）；本能力则直接归 `ErrUnavailable`，两者都 fail-closed 且都能让消费方单独识别配置故障，口径差异源于各自的兼容历史。

无法识别的返回码归入 `ErrInvalidCredential` 是**刻意的收紧默认**：把一个读不懂的响应当成可重试条件，可能把一次拒绝重试成一次意外放行。唯一的放宽是未识别码**随失败 HTTP 状态到达**时：5xx / 429 / 408 说的是「厂商侧故障」而非「读不懂的拒绝」，此时按状态判 `ErrRetryable`，其余状态仍收紧。返回码采用**字符串全等**匹配，不做前缀归类——厂商的 `isv.` 前缀下同时存在凭据类与配置类两种语义，前缀归类必然把两者混为一谈。

`context` 取消与超时**不归入上述任何类别**：`ctx` 被取消时错误满足 `errors.Is(err, context.Canceled)` 且**不标可重试**（重试与调用方的意图相悖）；deadline 到期时同时满足 `context.DeadlineExceeded` 与 `ErrRetryable`。

> **`err == nil` 不等于成功**：业务失败以 HTTP 200 + 非 `OK` 返回码送达。本包判定返回码后才投影结果；消费方无需自行判断，但若自行调用厂商 SDK，这是头号陷阱。

### AccessKeySecret 不外泄

签名为 HMAC，**密钥不上网**；但签名后的请求 URL 中带有 `AccessKeyId`、**用户的 `AccessToken`** 与 `Signature`，而传输失败返回的错误内嵌完整 URL。因此包内所有对外文本都经过脱敏：**密钥、访问标识与当次 token 一并**替换为 `[REDACTED]`，且同时匹配原始形态、query 编码形态与签名回显的二次编码形态；`Signature` 与 `SignatureNonce` 的参数值逐请求变化、无法按字面匹配，按参数名剥除。脱敏一律在截断**之前**执行——先截断会把机密切成不匹配的碎片，让残留前缀漏过。

`AccessKeyID` 的口径是刻意的不对称：错误文本里它伴随签名处于可重放的 URL 语境，故剥除；配置渲染里它只是账号标识（控制台可见），保留明文供运维识别。

`PhoneAuthConfig` 实现了 `String()`（值接收者）、`GoString()`、`fmt.Formatter`、`json.Marshaler` 与 `slog.LogValuer`，因此 `%v`/`%+v`/`%#v` 及 `%d` 等其他动词、`json.Marshal(cfg)` 与结构化日志记录 `cfg` 输出的同样是 `[REDACTED]`；反序列化方向未做改动，配置仍可从 JSON 读入。

本包**不写任何日志**，并对每个 SDK client 关闭了链路追踪（SDK 在检测到进程内全局 tracer 时会以完整请求 URI 命名 span，那会绕过本包脱敏）。消费方记录 `PhoneAuthConfig` 本身是安全的（已脱敏），但把 `AccessKeySecret` 字段单独取出来打印不在本包的保护范围内；另注意 SDK 自带的 `DEBUG=sdk` 环境变量调试开关会把完整请求 URI 打到标准输出，生产环境不应设置。

这种保护有例外，下列做法会输出密钥原文，请避免：

- 用 `%p` 打印 `PhoneAuthConfig`，或把 `PhoneAuthConfig`（含指针、切片、map 中的）误交给 `%w`；
- 用 `fmt` 或 `slog` 的文本处理器输出把 `PhoneAuthConfig` 放在**未导出字段**里的结构体；
- 以它为底层类型另定义类型（如 `type X phoneverify.PhoneAuthConfig`）后输出；
- 用 `encoding/xml` 等 `encoding/json` 以外的编码器输出。

验证器不受 `fmt` 各项的影响。

结构体**嵌入** `PhoneAuthConfig` 又自带 `String()` 或 `Error()` 时，`fmt` 会改用 `PhoneAuthConfig` 的格式化方法，输出配置内容（已脱敏）而不是你的文字，错误原因可能因此丢失。请改为具名字段，或让你的类型自己实现 `Format`：

```go
func (e loginError) Format(f fmt.State, verb rune) {
	fmt.Fprintf(f, fmt.FormatString(f, verb), e.Error())
}
```

### 并发与超时

`Verifier` 可被任意多个 goroutine 并发调用。厂商 SDK 的客户端在每次请求时改写自身的超时与传输层，因此本包**每次调用构造一次客户端**而不缓存共享——缓存共享客户端在 `-race` 下即报数据竞争。SDK 的 `GetMobile` 本身不接受 `context`，本包通过注入自定义传输层把调用方的 `ctx` 接进请求，使取消能真正中断在途请求。

### 集成示例

```go
verifier, err := phoneverify.NewVerifier(phoneverify.PhoneAuthConfig{
    AppKey:          os.Getenv("PHONE_AUTH_APP_KEY"),
    AccessKeyID:     os.Getenv("PHONE_AUTH_ACCESS_KEY_ID"),
    AccessKeySecret: os.Getenv("PHONE_AUTH_ACCESS_KEY_SECRET"),
})
if err != nil {
    // 未配置凭据：维持关闭姿态，对外返回 503
    return nil, err
}

phone, err := verifier.Verify(ctx, token)
switch {
case err == nil:
    return lookupOrCreateUserByPhone(phone.Mobile)
case errors.Is(err, phoneverify.ErrInvalidCredential):
    return nil, status401(err)
case errors.Is(err, phoneverify.ErrRetryable), errors.Is(err, phoneverify.ErrUnavailable):
    // 两者都是「现在无法判定」，一律不放行
    return nil, status503(err)
default:
    return nil, status502(err)
}
```

取厂商详情用于排查与工单：

```go
var vendorErr *phoneverify.VendorError
if errors.As(err, &vendorErr) {
    // vendorErr.Code / Message / RequestID / HTTPStatus 均已脱敏并限长
}
```

### DI 装配

容器只注册 `*phoneverify.PhoneAuthConfig` 作为配置扩展点（访问器 `Ptr_PhoneAuthConfig`），**不注册 `Verifier` 单例**——空配置构造必然失败。消费方在自己的组合根用实配置调 `NewVerifier`。

该扩展点是发给所有 scope 的**同一个共享指针**，且是**启动期扩展点**：请在容器装配阶段、任何 scope 开始服务之前写入。请求在途时写入会与每一个读取方竞争；此时把某个凭据置空，会让下一次构造转为 `ErrUnavailable`——能力被静默关闭，而链路上没有任何失败可供解释。

### 资质状态

厂商真实凭据尚未申请到位，当前验证覆盖到 stub 对拍与「未配置凭据即不可用」语义；真实链路联调另行安排。另有一项待核实：官方文档示例中手机号呈掩码形态，真实返回是完整号码还是掩码尚未确认——本包对此不做任何形态转换，原样透传。

> 两类机制的对照与选用依据见[本地验签 vs 服务端交换](#本地验签-vs-服务端交换)。

---

## 动态认证方案

**目前不可用。** `dynamicscheme` 包提供记录存储与带缓存的解析器，但经 `di.NewRoot()` 装配的服务不会启用它：设置 `WicketOptions.DynamicProviders.Enabled` 没有效果，也没有按 `Protocol` 创建认证 handler 的入口。需要多个外部提供者时，请在 `Freeze()` 之前静态注册。

以下是包内已有的类型。

### Provider 记录结构

```go
type Provider struct {
    Scheme      string            // 唯一方案名
    DisplayName string            // 显示名
    Enabled     bool              // 是否启用
    Protocol    string            // 协议类型
    Config      map[string]string // 协议参数（authority、client_id、scope 等）
}
```

### ProviderStore 接口

```go
type ProviderStore interface {
    GetProvider(scheme string) (*Provider, error)
    AllProviders() ([]*Provider, error)
    PutProvider(provider *Provider) error
    DeleteProvider(scheme string) error
}
```

包内提供内存实现 `dynamicscheme.NewMemoryStore()`。装配好的服务不会读取这个存储。

### Resolver 缓存

`dynamicscheme.Resolver` 在 ProviderStore 之上提供 TTL 缓存层，目前只能由宿主代码自己构造和调用。

---

## 登录方案与用户映射

外部登录处理器（Google、Facebook 等）须设置独立的 `SignInScheme`，例如 `wicket.ExternalCookieAuthenticationScheme`。处理器把外部身份写入这个临时方案，宿主的回调页读出它，映射为本地用户，再登录到缺省方案。外部身份通常没有 `sub`：没有独立 `SignInScheme` 的处理器会直接登录到缺省方案，此时 `SignIn` 返回 `server.ErrSignInWithoutSubject`，回调走下文的失败处理，不建会话。

```go
options.SetSignInScheme(wicket.ExternalCookieAuthenticationScheme)
```

用 `AddGoogleLogin`、`AddFacebookLogin`、`AddOAuthLogin` 登记的登录已经设好 `SignInScheme`。要改时只能用内置的名称，通常是 `wicket.external`；自定义名称的 cookie 处理器不会被使用。

宿主的回调页登录本地用户时，写明三个声明（规则见 [API 端点文档](api-contracts.md#登录票据的声明)）：

- `sub`：本地用户的标识。
- `auth_time`：用户在外部提供者处认证的时间。上游刚认证过就写当前时间；上游给出了自己的 `auth_time` 时可以沿用。
- `idp`：外部方案名。设过 `ClaimsIssuer` 时必须自己写。

客户端要求重新登录（`prompt=login`、`max_age`）时，须把 `prompt=login` 传给上游。上游没有重新认证而宿主照抄旧的 `auth_time` 时，授权端点答 `login_required`。

## 外部登录的安全规则

**登录状态**：每次登录的状态用一把随机密钥加密，密钥放在关联 cookie 里。不用配置，多实例可以互相接手。仍建议开启数据保护并在各实例共用密钥。要阻止别人写入关联 cookie，请给它的名称加上 `__Host-` 前缀，不要设置它的 `Path`，并使用 HTTPS。

**关联 cookie**：它含有密钥，不要把 `Cookie` 与 `Set-Cookie` 头写进日志。生产环境须用 HTTPS；TLS 在代理处终止时，请设置可信代理，或把 cookie 的 `SecurePolicy` 设为 `CookieSecurePolicyAlways`。代理去掉了路径前缀时，请设置带该前缀的 `auth.Feature`，或自己设置 cookie 的 `Path`。

**时限**：从跳往提供者到返回，默认 15 分钟，用 `SetRemoteAuthenticationTimeout` 调整，须为正数，超过 400 天按 400 天计。设得很短时，请保证各实例的时钟一致。超时的登录失败，可在 `OnRemoteFailure` 里用 `errors.Is(ctx.Failure, authcore.ErrRemoteLoginExpired)` 识别；此时 `ctx.Properties` 为 nil，应让用户重新登录。

**多个标签页**：可以同时登录，互不影响。同一浏览器未完成的登录超过 20 个时，较早的会被放弃。

**重复回调**：登录完成后浏览器会删除关联 cookie，再次回调会失败。同时到达的重复回调由提供者的一次性授权码限制。

**跳转**：wicket 不跟随提供者的令牌端点和用户信息端点返回的跳转，这类响应按失败处理。自定义端点时请填最终地址。

**错误与日志**：错误只含状态码和提供者的错误码，Facebook 只有状态码；不含令牌、密钥、授权码和请求地址。需要更多信息时，请到提供者后台查看。

在 `OnCreatingTicket` 里自己向提供者发请求时，使用：

    response, err := oauthcore.SendBackchannel(ctx.Request.Context(), ctx.Backchannel, request)

提供者支持时，把令牌放在 `Authorization` 头里。Facebook 的文档只记载 `access_token` 参数，wicket 按此发送；你若在自己的 Transport 或出口代理里记录请求地址，请去掉 `access_token` 与 `appsecret_proof`。

**自写处理器**：直接基于 `authcore.RemoteHandler` 的处理器，发起时调用 `GenerateCorrelationId`，回调时调用 `ValidateCorrelationId`，就自动得到时限、cookie 的属性与清理。以下几项须自己做：

- state 带回 `Properties.Items` 的全部内容；
- 用 `authcore.NewLoginStateFormat` 加密、用 `ReadState` 读取，读出后必须再调用 `ValidateCorrelationId`，通过之前不要使用其中的内容；
- 用 `oauthcore.SendBackchannel` 发请求；
- 限制响应大小；
- 不把令牌写进错误和日志。

## 外部认证失败处理

当外部 IdP 认证失败时，中间件将用户重定向到配置的失败路径：

```go
cfg.SetExternalFailurePath("/account/external-failure")
```

该路径通过 `auth.Options.ExternalFailurePath` 传递到核心认证中间件。

跳到这个地址时，参数总是 `error=external_login_failed`（常量 `auth.ExternalLoginFailedError`），原因只写在日志里：WARN `request-handler processing failed`。没有配置失败路径时答 500，正文为 `External login failed.`。

两种情形不跳到这里：用户在提供者处拒绝授权，而该登录设了 `AccessDeniedPath`，这时跳到 `AccessDeniedPath`；事件自己写了响应，这时以它写的为准。

### 远程认证与 OAuth 事件的错误语义

远程 handler（`auth/core.RemoteHandler` 及其上的 `auth/oauth/core` handler）的事件回调返回 error 时，按"该外部登录腿失败"处理：

- `OnRemoteFailure`、`OnTicketReceived`、`OnAccessDenied` 返回 error：不论事件把 `Result` 置成什么，`HandleRequest` 都返回包装后的错误（`An error was returned from the <事件名> event. …`，可用 `errors.Is` 匹配宿主原错误），不再登录（`SignIn`）、不再跳转；`OnAccessDenied` 的 error 不会被包成 "Invalid return state"，也不会再交给 `OnRemoteFailure`。中间件记一条 Warn（`request-handler processing failed`），并写外部失败响应（配置了 `ExternalFailurePath` 时跳转，否则 500）。
- 事件已经通过其上下文的 `Response` 写了响应时，中间件不再覆写，客户端只收到事件写的那份；`HandleRequest` 仍返回该错误，供日志使用。
- `OnTicketReceived` 未返回 error、也没写响应，而是以 `ctx.Fail(err)` 拒绝：`HandleRequest` 返回 `An error was returned from the TicketReceived event. …`（可用 `errors.Is` 匹配 `err`；`ctx.Fail(nil)` 同样是拒绝，此时以 `auth/core/events` 的 `ErrFailWithoutError` 代替 `err`，它包装 `wicket.InvalidOperationException`；因此只应在确要拒绝时调用 `Fail`，不要写成 `ctx.Fail(validate())` 而不先判 nil），不登录、不跳转、不放行到下游，也不再交给 `OnRemoteFailure`；中间件记同一条 Warn 并写外部失败响应。已经写了响应再 `Fail` 的情形见下文“通过上下文写了响应却没调用 `HandleResponse()`”一条。
- `OnTicketReceived` 未返回 error、也没写响应，而是把 `Result` 设为既非 Handled 也非 Skipped、`Failure` 与 `Ticket` 均为 nil 的结果（如 `auth.HandleRequestFail(nil, nil)`、`auth.HandleRequestNoResult()`、`&auth.HandleRequestResult{}`）：同样视为拒绝，`HandleRequest` 返回 `An error was returned from the TicketReceived event. …`（可用 `errors.Is` 匹配 `wicket.InvalidOperationException`），其余处理与上一条相同。要继续登录，应保持 `ctx.Principal` 与 `ctx.Properties` 非 nil，并保持 `Result` 为 nil 或调用 `ctx.Success()`。
- `OnTicketReceived` 之后登录的身份以 `ctx.Principal` / `ctx.Properties` 为准：`Result` 的 ticket 只表示放行，它带的 principal 与 properties 被忽略。要换登录身份，须改 `ctx.Principal` / `ctx.Properties`，不要靠把 `Result` 设为带另一 ticket 的成功结果。`ctx.Properties` 可就地修改，也可整体替换为新实例；登录前 handler 会在所用实例的 `Items` 中写入标识该远程 scheme 的 `.AuthScheme` 项（覆盖已有值），因此替换用的实例及其 `Items` 应每次新建，不要在请求间共享。
- `OnTicketReceived` 之后要登录时 `ctx.Principal` 为 nil（不论是事件置 nil，还是远程认证步骤给出的 ticket 就没有 principal、事件也未补上）：视为拒绝，`HandleRequest` 返回 `No principal is available to sign in after the TicketReceived event. …`（可用 `errors.Is` 匹配 `wicket.InvalidOperationException`），其余处理与 `ctx.Fail(err)` 拒绝相同。判定只看 `ctx.Principal`：`Result` 为 nil、调用了 `ctx.Success()`，或 `Result` 的 ticket 另带 principal，都一样拒绝；非 nil 但无身份的 principal 不在此列。事件返回 error、已写响应、Handled、Skipped、Fail 以及上文的无 `Failure`、无 `Ticket` 结果，仍按各自的规则处理。要拒绝登录，应调用 `ctx.Fail(err)`，不要靠把 principal 置 nil。
- `OnTicketReceived` 之后要登录时 `ctx.Properties` 为 nil（事件置 nil）：同样视为拒绝，`HandleRequest` 返回 `No properties are available to sign in with after the TicketReceived event. …`（可用 `errors.Is` 匹配 `wicket.InvalidOperationException`），其余处理与 `ctx.Fail(err)` 拒绝相同。判定只看 `ctx.Properties`：`Result` 为 nil、调用了 `ctx.Success()`，或 `Result` 的 ticket 另带 properties，都一样拒绝；`ctx.Principal` 也为 nil 时按上一条报 nil principal 错误；替换为非 nil 的新实例不在此列。事件返回 error、已写响应、Handled、Skipped、Fail 以及上文的无 `Failure`、无 `Ticket` 结果，仍按各自的规则处理。要拒绝登录，应调用 `ctx.Fail(err)`，不要靠把 properties 置 nil。
- `OnTicketReceived` / `OnAccessDenied` 未返回 error、但通过上下文写了响应却没调用 `HandleResponse()`（`Result` 为 nil、Skipped、Fail 或无结果；也包括内嵌 `Result` 为 nil 的结果，如 `&auth.HandleRequestResult{}`）时，按已处理对待：记一条 Warn（含 scheme），`OnTicketReceived` 之后不再登录、不再跳回 `ReturnUri`（以 `Fail(err)` 拒绝时，`HandleRequest` 不返回 `err`，它只出现在该 Warn 的 `failure` 属性中；`Fail(nil)` 时该属性为 `ErrFailWithoutError` 的文本），`OnAccessDenied` 之后不再跳 `AccessDeniedPath`、不再进入 `OnRemoteFailure`、也不放行到下游。事件直接写入它自己持有的其他 writer 时不在此列，仍可能被二次写入。
- 宿主构造的、内嵌 `*auth.Result` 为 nil 的 `auth.HandleRequestResult` 不会引发 panic：`Handled: true` / `Skipped: true` 照常生效；两者都未设的空结构（`&auth.HandleRequestResult{}`）绝不登录，未写响应时按位置处理如下（`OnTicketReceived` 见上文）：
  - `HandleRemoteAuthenticate` 覆写返回它，或 `OnAccessDenied` 把 `Result` 设为它：按无 ticket 的失败处理，以 `Invalid return state, unable to redirect. …`（可用 `errors.Is` 匹配 `wicket.InvalidOperationException`）触发一次 `OnRemoteFailure`；`OnAccessDenied` 之后不跳 `AccessDeniedPath`。
  - `OnRemoteFailure` 把 `Result` 设为它：视为未给出 `Failure`，`HandleRequest` 返回原始失败；事件还清空了 `ctx.Failure` 时返回 `No authentication ticket is available …`（错误链含原始失败）。
  - 已写响应时一律按已处理对待并记一条 Warn；远程认证步骤与 `OnRemoteFailure` 的情形下 `HandleRequest` 仍返回失败，供日志使用。
  - 自行调用 `HandleAccessDeniedError` 的覆写会原样拿到事件设的结果，读取 `None` / `Failure` / `Ticket` 前须先判 `result.Result != nil`。
- `HandleChallenge` / `HandleForbidden` 覆写返回的 error 由 `Handler.Challenge` / `Forbid`（以及 `auth.Service.Challenge` / `Forbid`）原样返回；OAuth 质询中 `OnRedirectToAuthorizationEndpoint` 返回的 error 包装为 `An error was returned from the RedirectToAuthorizationEndpoint event. …` 后由 `Challenge` 返回。
- 事件保持默认（返回 nil、不设 `Result`、不写响应）时行为不变。

这与 `auth/jwt` 事件的语义不同：JWT Handler 的 `OnChallenge` / `OnForbidden` 返回 error 时只记一条 Warn 日志并照写默认的 401 / 403（见上文"事件钩子"），不把错误返回给调用方。

### 外部登录重定向使用 303 See Other

上游 IdP 以 `form_post` 回到回调地址时，后续跳转若用 302，部分用户代理可能沿用 POST。宿主可让 auth 包发出的外部登录跳转改用 303：

```go
cfg.SetExternalLoginSeeOtherRedirects(true)
```

- 默认关闭，下列跳转均为 302 Found；开启后均为 303 See Other，`Location` 不变。
- 覆盖的四个跳转：
  - 外部登录回调成功后跳回 `ReturnUri`（本地地址及无 scheme、无 authority 的相对引用，首个 `?` 之前的原始反斜杠编码为 `%5C`；查询串、绝对地址与 `//host` 等带 authority 的地址，以及 `url.Parse` 解析失败的非本地值不受影响；与本开关无关）；
  - 上游返回 `access_denied` 时跳到 `AccessDeniedPath`；
  - 中间件把失败的外部登录跳到 `ExternalFailurePath`；
  - OAuth 质询默认事件 `OnRedirectToAuthorizationEndpoint` 跳到上游授权端点。
- 开关经 `auth.Options.UseSeeOtherRedirects` 按请求从请求 scope 读取；请求不在 wicket 请求 scope 内或选项不可用时回落 302。
- 宿主自定义 `OnRedirectToAuthorizationEndpoint`、`OnAccessDenied` 等事件并自行写跳转时，状态码由宿主负责，本开关不介入。
- 与 `WicketOptions.UseSeeOtherRedirects` 相互独立：后者只管协议端点（authorize、endsession 等）的重定向，本开关只管 auth 包的上述四个跳转；两者互不影响。

---

## Cookie 认证方案

Wicket 预留两个 Cookie 方案名：

| Scheme | 常量 | 用途 |
|--------|------|------|
| `wicket` | `wicket.DefaultCookieAuthenticationScheme` | 主会话 Cookie |
| `wicket.external` | `wicket.ExternalCookieAuthenticationScheme` | 外部 IdP 临时 Cookie |

**Wicket 不内置 Cookie 认证 Handler**，这两个方案的 Handler 由宿主提供。`ServerConfig.SetAuthenticationHandlerProvider` 是这两个方案的正式扩展点：

- **注入方式**：`cfg.SetAuthenticationHandlerProvider(wicket.DefaultCookieAuthenticationScheme, factory)`（`wicket.external` 同理）。`di/dsl_core.go` 对这两个方案的 keyed 注册（transient）先查该注入缝，工厂返回非 nil 的 `auth.Handler` 时使用之。
- **须注册方案**：默认装配不向 `SchemeProvider` 静态注册任何方案。宿主还须调用 `SchemeProvider.AddScheme(auth.NewScheme(<方案名>, <handler 类型名>))`；未注册的方案，Handler provider 的 `GetHandler` 返回 `(nil, nil)`，不会解析 keyed Handler，此时 `auth.Service` 的 `Authenticate` 得到无结果，`SignIn` / `SignOut` / `Challenge` / `Forbid` 返回 nil 且不报错（静默无操作）。
- **登录/登出**：宿主 Handler 要支持 `auth.Service.SignIn` / `SignOut`，还须实现 `auth.SignInHandler` / `auth.SignOutHandler`；只实现 `auth.Handler` 时二者返回 `sign-in is unsupported` / `sign-out is unsupported`。
- **回落行为**：未注入工厂，或工厂返回 nil 时，keyed 注册回落 `authcore.NewUnsupportedHandler()`：
  - `Authenticate` 返回无结果（`auth.NoResult()`），不报错；
  - `Challenge` / `Forbid` 返回错误 `challenge is unsupported` / `forbid is unsupported`；
  - 该 Handler 不实现登录/登出，`auth.Service.SignIn` / `SignOut` 返回错误 `sign-in is unsupported` / `sign-out is unsupported`。
- **与其他方案的区别**：对 Google / Facebook / JWT Bearer 方案，同一注入缝是**覆盖**内置 Handler；未注入时使用内置 Handler，而非 unsupported handler。其他方案名不查该注入缝。
- **每个请求都会认证**：经过中间件的请求都会用默认方案调用一次 `Authenticate`，包括 discovery、JWKS、令牌端点与宿主自己的页面；授权、登出等交互请求会调用两到四次。没有 cookie 时应立即返回 `auth.NoResult()`，不要查询会话库。
- **减少查询**：Handler provider 在每个请求作用域内按方案缓存已激活的 Handler。一个请求先后有两个作用域，认证中间件用一个，端点与宿主页面用另一个，因此会有两个 Handler 实例。需要查库的 Handler 把结果存进自己的字段时，每个请求最多查两次；要只查一次，用 `UseWicket` 外层的中间件把请求内缓存放进请求的 context。两种做法都要在 `SignIn`、`SignOut` 中清空缓存，否则登出之后同一请求里仍会得到已登出的用户。

工厂每次须返回新的 handler，因为 handler 保存它初始化时的请求。handler 若有 `Close` 方法，会在请求处理结束后被调用。连接池等由多个请求共享的资源须放在具名字段里，不要内嵌，也不要在 handler 的 `Close` 里关闭：内嵌会把资源的 `Close` 变成 handler 的 `Close`，第一个请求结束时就会关掉它。handler 只有 `CloseAsync` 时，每个请求记一条错误日志，应改为提供 `Close`。

宿主注入示例（与仓库内测试宿主 `test/integration/common/client_registration_host.go`、`test/conformance/fapi2host/main.go` 的做法一致）：

```go
cfg.SetAuthenticationHandlerProvider(wicket.DefaultCookieAuthenticationScheme, func(p godi.Provider) auth.Handler {
    return newHostCookieHandler(godi.GetRequired[services.UserSession](p)) // 宿主自己的 Cookie Handler
})
if err := godi.GetRequired[*authcore.SchemeProvider](root).AddScheme(
    auth.NewScheme(wicket.DefaultCookieAuthenticationScheme, "cookie"),
); err != nil {
    // 处理错误
}
```

Cookie 选项类型 `authcookies.AuthenticationOptions` 由默认装配注册（含数据保护的 PostConfigure），宿主的 Cookie Handler 可从选项体系读取。

登录/登出地址与该选项的关系：

- **启动期显式设置**：`WicketOptions.UserInteraction` 的 `LoginUrl`、`LoginReturnUrlParameter`、`LogoutUrl` 默认均为空，宿主应在 `cfg.Freeze()` 之前（`Freeze` 校验其中的 `LoginUrl`、`LogoutUrl`，之后改写不再校验）从根容器取 `*options.WicketOptions`（`config/options` 包，单例）显式设置这三项，且先于创建该 cookie 选项（`wicket` 方案的 `LoginPath`、`LogoutPath` 取自其中的本地地址）：

  ```go
  wicketOptions := godi.GetRequired[*options.WicketOptions](root)
  wicketOptions.UserInteraction.LoginUrl = "/account/login"
  wicketOptions.UserInteraction.LoginReturnUrlParameter = "returnUrl"
  wicketOptions.UserInteraction.LogoutUrl = "/account/logout"
  ```

- **补值时机**：留空的项在按名创建补值方案的 cookie 选项时，才由该选项的 `LoginPath`、`ReturnUrlParameter`、`LogoutPath` 补写。补值方案名取 `WicketOptions.Authentication.CookieAuthenticationScheme`，空则取 `auth.Options.DefaultAuthenticateScheme`，再空则取 `DefaultScheme`（默认装配为 `wicket`）。在此之前的登录、登出重定向使用空值。默认配置下，`Options[*authcookies.AuthenticationOptions].Value()` 以空名创建，不触发补值。
- **数据竞争**：补值无锁改写共享的 `WicketOptions.UserInteraction`，登录、登出重定向在请求期读取它；若补值发生在开始服务之后，则与并发请求的读取有数据竞争，并发的按名创建之间也有。三项都显式设为非空时不发生补写，也就没有此竞争。
- **依赖补值时**：须在开始服务前（同样宜在 `cfg.Freeze()` 之前）从根容器取 `OptionsFactory[*authcookies.AuthenticationOptions]`（`di/options` 包），按补值方案名调用一次 `Create` 并处理其错误。工厂不缓存，每次 `Create` 都重跑 PostConfigure：预取后仍为空的项，之后每次创建仍会改写（来源值为空时也写），数据竞争依旧。
- **默认装配须显式设置两个地址**：默认装配只给 `ReturnUrlParameter` 默认值（`returnUrl`），没有独立来源给 `LoginPath`、`LogoutPath` 赋值；`wicket` 方案的这两项反取自 `UserInteraction`，留空即为空。因此预取补不出 `LoginUrl`、`LogoutUrl`，只能显式设置。

---

## 完整集成示例

可直接运行、有端到端测试的完整宿主见 [examples/quickstart](../examples/quickstart)，装配说明见 README 的[快速开始](../README.md#快速开始)。在其基础上接入外部提供者时，在 `cfg.Freeze()` 之前按上文各节配置，为处理器设置独立的 `SignInScheme`，并设置外部认证失败路径：

```go
cfg.SetExternalFailurePath("/account/external-failure")
```
