# Wicket API 端点

## 协议端点

Wicket 实现标准 OIDC/OAuth 2.0 协议端点，通过 `hosting.EndpointRouter` 按路径分发。路由路径常量见 `constants.go`（`ProtocolRoutePaths*`）。

### 端点列表

| 端点名 | 路径 | 方法 | Handler | 说明 |
|--------|------|------|---------|------|
| Authorize | `/connect/authorize` | GET/POST | `AuthorizeHandler` | 授权端点 |
| Authorize Callback | `/connect/authorize/callback` | GET/POST | `AuthorizeCallbackHandler` | 授权回调（外部 IdP 返回） |
| Token | `/connect/token` | POST | `TokenHandler` | 令牌端点 |
| Discovery | `/.well-known/openid-configuration` | GET | `DiscoveryHandler` | OIDC 发现文档 |
| Discovery JWKS | `/.well-known/openid-configuration/jwks` | GET | `DiscoveryKeyHandler` | JSON Web Key Set |
| Authorization Server Metadata | `/.well-known/oauth-authorization-server`（issuer 含路径时其后接该路径） | GET | `AuthorizationServerMetadataHandler` | OAuth 2.0 授权服务器元数据（RFC 8414），见下文「授权服务器元数据（RFC 8414）」 |
| UserInfo | `/connect/userinfo` | GET/POST | `UserInfoHandler` | 用户信息端点 |
| Introspection | `/connect/introspect` | POST | `IntrospectionHandler` | 令牌内省（RFC 7662）；`Accept` 请求 `application/token-introspection+jwt` 时返回签名 JWT（RFC 9701），见下文「JWT 形式的内省响应（RFC 9701）」 |
| Revocation | `/connect/revocation` | POST | `TokenRevocationHandler` | 令牌撤销（RFC 7009） |
| Device Authorization | `/connect/deviceauthorization` | POST | `DeviceAuthorizationHandler` | 设备授权（RFC 8628） |
| End Session | `/connect/endsession` | GET/POST | `EndSessionHandler` | 登出端点 |
| End Session Callback | `/connect/endsession/callback` | GET | `EndSessionCallbackHandler` | 登出回调 |
| Check Session | `/connect/checksession` | GET | `CheckSessionHandler` | 会话状态 iframe |
| CIBA | `/connect/ciba` | POST | `BackchannelAuthenticationHandler` | 后端通道认证 |
| Pushed Authorization Request | `/connect/pushedauthorization` | POST | `PushedAuthorizationRequestHandler` | 推送授权请求（RFC 9126），仅在 `EnablePushedAuthorizationRequests` 后路由，见下文「推送授权请求（PAR）」 |
| Client Registration | `/connect/register` | POST；带 `client_id` 查询参数时 GET/PUT/DELETE | `clientregistration` 子包 | 动态客户端注册（RFC 7591）与客户端配置的读取、更新、删除（RFC 7592），仅在 `clientregistration.Enable` 后路由，见下文「动态客户端注册（RFC 7591）」 |

**端点开关（`Endpoints.Enable*`）**：全部已注册端点的 handler 都检查各自的开关，关闭时返回 404（空响应体）；默认值均为 `true`。

| 开关 | 端点 |
|------|------|
| `EnableAuthorizeEndpoint` | Authorize 与 Authorize Callback（两条路由共用一个开关） |
| `EnableTokenEndpoint` | Token |
| `EnableIntrospectionEndpoint` | Introspection |
| `EnableBackchannelAuthenticationEndpoint` | CIBA |
| `EnableTokenRevocationEndpoint` | Revocation |
| `EnableDeviceAuthorizationEndpoint` | Device Authorization |
| `EnableDiscoveryEndpoint` | Discovery、Discovery JWKS 与 Authorization Server Metadata |
| `EnableUserInfoEndpoint` | UserInfo |
| `EnableEndSessionEndpoint` | End Session 与 End Session Callback |
| `EnableCheckSessionEndpoint` | Check Session |

- **检查顺序有两种，并存**。Authorize、Authorize Callback、Token、Introspection、CIBA、Revocation、Device Authorization 先检查开关：关闭时对任何请求（不论方法、内容类型、凭据）都返回 404，且不读取请求。Discovery、Discovery JWKS、Authorization Server Metadata、UserInfo、End Session、End Session Callback、Check Session 先检查请求方法：不允许的方法仍返回 405，End Session 对 POST 还先检查内容类型（415）与表单解析（400）；其中 Authorization Server Metadata 检查的开关是 `EnableDiscoveryEndpoint`。PAR 不属于这两种：它不受 `Endpoints.Enable*` 控制，handler 不做开关检查（是否路由只取决于 `EnablePushedAuthorizationRequests`，见下文 PAR 一段）。
- **方法与内容类型**。Token 与 CIBA 在开关之后、读取请求之前检查：非 POST → 405，非 `application/x-www-form-urlencoded` → 415（此前两者都进入解析与客户端认证并答 400）；这两项检查不依赖 options，以已标 Deprecated 的构造函数直接构造的 handler 同样执行；405/415 时不调用客户端认证、DPoP、请求校验或令牌签发。
- **405 带 `Allow`**（RFC 9110 §15.5.6）。所有端点的 405 响应都带 `Allow` 头列出该端点允许的方法：Discovery、Discovery JWKS、Authorization Server Metadata、Check Session 接受 GET 与 HEAD，为 `GET, HEAD`；Authorize Callback 与 End Session Callback 有副作用，只允许 GET，为 `GET`；只允许 POST 的端点（Token、CIBA、Introspection、Revocation、Device Authorization、PAR）为 `POST`，UserInfo 与 End Session 为 `GET, POST`；DCR 端点的 `Allow` 见下文 DCR 一节。开关关闭答 404 时不带 `Allow`。Authorize 端点没有 405：非 GET 的非表单请求答 415。
- **被关闭的端点由 wicket 回答 404**，请求不会交给宿主的下一个 handler；宿主不能靠关闭开关让自己的 handler 接管同一路径。
- **开关只管自己的端点，不联动**。例如关闭 token 端点后，授权端点、设备授权端点、CIBA 端点仍可发起，但签发出的授权码、device code、`auth_req_id` 无处兑换；关闭 authorize 后，进行中的登录 / 同意流程回到 callback 时得到 404。
- **开关由经组合根装配的 handler 执行**。以 `handlers.NewAuthorizeHandler`、`handlers.NewAuthorizeCallbackHandler`、`handlers.NewTokenHandler`、`handlers.NewIntrospectionHandler`、`handlers.NewBackchannelAuthenticationHandler` 这五个既有构造函数（已标 Deprecated）直接构造的 handler 不持有 options、不执行开关，开关设为 `false` 时仍照常服务；需要自建的 handler 执行开关时，改用接收 options 的 `handlers.NewAuthorizeHandlerWithOptions`、`handlers.NewAuthorizeCallbackHandlerWithOptions`、`handlers.NewTokenHandlerWithOptions`、`handlers.NewIntrospectionHandlerWithOptions`、`handlers.NewBackchannelAuthenticationHandlerWithOptions`。
- 开关关闭时 discovery 文档的变化见下文"Discovery 文档结构"一节"按装配事实过滤"的说明。
- **路径的比较**：先按百分号解码，再不区分大小写比较，因此 `/CONNECT/Token` 与 `/connect%2Ftoken` 都由令牌端点应答。末尾多斜杠的写法不匹配，交给宿主的下一个 handler；例外是 `/.well-known/oauth-authorization-server/` 之下的路径，与 issuer 的路径不符时由 wicket 自己答 404。代理或前置中间件按路径限流或限制来源时，宜只放行上表列出的写法；做不到时，须先解码并统一大小写再比较。

mTLS 别名（`/connect/mtls/*`）只在调用 `EnableClientCertificateAuthentication` 之后提供，未调用时请求落到宿主的下一个 handler（通常 404），见 [mTLS 客户端认证接入指南](./mtls-client-auth-guide.md)。

PAR 端点不受 `Endpoints.Enable*` 控制（`EndpointsOptions` 没有它的开关）：唯一开关是 `ServerConfig.EnablePushedAuthorizationRequests`。未启用时 `/connect/pushedauthorization` 与 mTLS 别名 `/connect/mtls/pushedauthorization` 的路由不产出 handler，请求落到宿主的下一个 handler（通常 404）；mTLS 别名另需 `EnableClientCertificateAuthentication`。`EnableAuthorizeEndpoint` 关闭时 PAR 端点照常应答，但 discovery 不宣告 `pushed_authorization_request_endpoint`、`require_pushed_authorization_requests` 与 PAR 的 mTLS 别名（推送的请求无处继续）。

DCR 端点同样不受 `Endpoints.Enable*` 控制：唯一开关是 `ServerConfig` 上的启用声明，由 `clientregistration.Enable` 写入。未启用时 `/connect/register` 的路由不产出 handler，请求落到宿主的下一个 handler（通常 404）。

## 受信代理转发头

wicket 在终止 TLS 的反向代理之后运行时，收到的请求是 `http://内部主机`。`WicketOptions.TrustedProxy`（`*config/options.TrustedProxyOptions`）声明受信的代理，让 `ServerUrls.Origin()` 按代理写入的转发头推导 scheme 与 host。

### 选项与默认值

```go
options.TrustedProxy = &config_options.TrustedProxyOptions{
	Networks: []string{"10.0.0.0/8", "fd00::/8"},
	Headers: config_options.TrustedProxyHeaderXForwardedProto |
		config_options.TrustedProxyHeaderForwardedProto,
}
```

- `Networks`：受信直连对端，每项为 CIDR（`netip.ParsePrefix`）或单个 IP（视为 `/32`、`/128`），两侧空白先去掉。非法条目被忽略，不 panic，也不信任任何对端（fail closed）。要信任任意对端须显式写 `0.0.0.0/0`、`::/0`。
- `Headers`：位标志，逐个声明采信的转发参数：`TrustedProxyHeaderXForwardedProto`、`TrustedProxyHeaderXForwardedHost`、`TrustedProxyHeaderForwardedProto`（RFC 7239 `Forwarded` 的 `proto`）、`TrustedProxyHeaderForwardedHost`（`Forwarded` 的 `host`）。未声明的头一律不读。
- 默认值：`NewWicketOptions()` 填 `NewTrustedProxyOptions()`，即零值（无网段、无头），等于关闭。`TrustedProxy` 为 nil（如手工构造的 `WicketOptions`）同样等于关闭。关闭时输出与未引入该选项时逐字节相同。

### 生效条件

以下三条同时满足才读转发头，否则 scheme 取 `r.TLS`、host 取 `r.Host`，与原行为一致：

1. `Headers != 0`；
2. `Networks` 中至少有一个合法条目；
3. 直连对端受信：`r.RemoteAddr` 先按 `host:port`、再按裸 IP 解析，IPv4-mapped 地址先 Unmap，落在某个网段内。为空或无法解析按不受信处理。

### 采信顺序与取值

- scheme：`Forwarded` 的 `proto`（若已声明）→ `X-Forwarded-Proto`（若已声明）→ 请求自身。host：`Forwarded` 的 `host` → `X-Forwarded-Host` → `r.Host`。scheme 与 host 各自独立回退，某一来源缺失或非法就看下一个。
- **只取最右值**。最右一项由受信直连对端写入，再往左的项可能来自客户端（RFC 7239 §8.1）。同名头的多行按出现顺序以 `,` 连接成一个列表，空列表元素跳过。多级代理的部署应让最后一跳**覆盖**这些头，而不是追加。
  - `X-Forwarded-*`：取最右一个非空项并去两侧空白；该项非法时直接回退，不再往左找。
  - `Forwarded`：按 RFC 7239 §4 解析整个列表。元素以 `,` 分隔（两侧可有空白），pair 以 `;` 分隔，值为 token 或 quoted-string（支持 `\` 转义，引号内的 `,`、`;` 不分隔），参数名大小写不敏感。`;`、`=` 两侧不允许空白。整个列表有任何语法错误，或最右元素中同一参数出现两次，整个头视为不存在。只看最右元素的 `proto` / `host`。注意带端口的 host 含 `:`，不是 token，须写成 quoted-string（`host="id.example:8443"`）。
- **值校验**。scheme 只接受大小写不敏感的 `http` / `https`，输出小写。host 须形如 `name[:port]` 或 `[IPv6][:port]`：name 非空，只含字母、数字与 `-._~`；方括号内须为 IPv6 地址；port 为 1–5 位十进制数，取值 1–65535。含 `/ \ @ ? # %`、空白、控制字符、非 ASCII 或多余 `:` 的值都不合法，按回退处理，原值不会输出。

### 风险

被信任的对端可以决定 wicket 对外报告的 origin（issuer、端点地址、重定向目标）。`0.0.0.0/0`、`::/0` 让任何能直连 wicket 的客户端都能伪造 origin，只应在 wicket 只能经代理访问时使用。受信对端同样决定 cookie 是否带 `Secure`：它转发 `https` 时明文到达的请求也会写出 `Secure` cookie，转发 `http` 时即使经 TLS 到达也不带 `Secure`。受信对端也决定发给外部 IdP 的 `redirect_uri`（及 AccessDenied 重定向的绝对地址）。`X-Forwarded-Host` 尤需谨慎：常见代理只设置 `X-Forwarded-Proto`，客户端自带的 `X-Forwarded-Host` 会被原样透传，因此只有代理确实覆盖该头时才声明 `TrustedProxyHeaderXForwardedHost`。

### 受影响面

开启后经容器解析的 `services.ServerUrls` 与 `services.IssuerNameService` 都按上述规则推导 origin，进而影响：

- issuer（未配置 `IssuerUri` 时）与 discovery 文档中的全部端点地址；
- `~/` 形式的交互地址（`UserInteraction.ErrorUrl`、`LogoutUrl`、登录 / 同意等页面）生成的绝对重定向；
- 未设置 DPoP 外部基址时，token、PAR、userinfo 端点期望的 `htu`（`urls.BaseUrl()`）与服务端 nonce 的签发面（issuer）；
- 动态客户端注册响应中的 BaseUrl（`registration_client_uri` 等）；
- return URL 解析中对本站 origin 的剥离；
- cookie 的 `Secure` 标志：message cookie（写入与清除）以及 `cookies.CookieSecurePolicySameAsRequest` 策略的 builder（如外部认证的 correlation cookie）按推导出的 scheme 判定，`https` 才带 `Secure`，因此 TLS 请求而受信对端转发 `http` 时不带 `Secure`。builder 从请求 context 读选项，由 `hosting.ScopeMiddleware` 每请求从 scope 解析 `WicketOptions` 写入（`trustedproxy.WithOptions`）；未经 `ScopeMiddleware` 的请求仍按 `r.TLS` 判定。判定实现在 `trustedproxy` 包（`Origin`、`IsHTTPS`），与 `ServerUrls.Origin()` 共用。
- 外部认证（OAuth、Google 等远程方案）发给 IdP 的回调地址 `redirect_uri`（challenge 与换码）及 AccessDenied 重定向的绝对地址：由 `auth/core` 的 `BuildRedirectUri` 经 `trustedproxy.Origin` 推导 scheme 与 host，选项同上述 builder 从请求 context 读取；未经 `hosting.ScopeMiddleware` 的请求仍按 `r.TLS` / `r.Host`。

### 不受影响面

- `dpop.RequestOrigin` 仍直接读 `r.TLS` / `r.Host`；
- 会话 cookie（`UserSession`）的 `Secure` 取自静态选项 `ServerSideSessions.CookieSecure`，不看请求；`CookieSecurePolicyAlways`、`CookieSecurePolicyNone` 策略的 builder 也不受影响；
- `SetDPoPExternalBaseUrl` 已设置时仍优先决定 DPoP `htu`；
- `IssuerUri` 已配置时仍优先决定 issuer；
- `X-Forwarded-For` / `-Port` / `-Prefix`、`Forwarded` 的 `for` / `by` 不被处理，`ServerUrls.BasePath()` 不变。

### `~/` 路径的前导斜杠

`ServerUrls.GetWicketRelativeUrl` 处理 `~/` 前缀时，会去掉其后余下的全部前导 `/` 再拼 `BaseUrl()`：`~/error`、`~//error`、`~///error` 都得到 `<BaseUrl>error`，`~/` 得到 `<BaseUrl>`。注意 `utils.IsLocalUrl` 仍把 `~//…` 视为非本地地址（防开放重定向），登录、同意、授权错误与登出结果只对本地地址调用 `GetWicketRelativeUrl`，因此 `LoginUrl` / `ConsentUrl` / `ErrorUrl` / `LogoutUrl` 应写成 `~/error` 这类单斜杠形式。

`ServerConfig.Freeze()` 检查五个交互地址 `LoginUrl`、`ConsentUrl`、`ErrorUrl`、`LogoutUrl`、`DeviceVerificationUrl`：对前四个字段，去掉前导 ASCII 控制字符与空格（字节 ≤ 0x20）后以 `~` 开头的值，原值必须满足 `utils.IsLocalUrl`，否则 panic；`DeviceVerificationUrl` 只要（同样去掉前导字节后）以 `~` 开头一律拒绝，`~/device`、`~/` 等本地 `~/` 值也不例外。因此 `~`、`~error`、`~\error`、`~//error`、`~/\error`、含 ASCII 控制字符的 `~/…`，以及前导空白加 `~…`（如 ` ~/error`；浏览器会剥掉这些前导字节）都被拒绝。对容器已物化的每个 `WicketOptions`，任一字段不合规即 panic，消息点名字段（如 `UserInteraction.LoginUrl`）与原值，并提示改写为 `~/path`；`DeviceVerificationUrl` 例外，消息不说“不是本地地址”，提示改写为 `/path`——设备授权响应生成器只把本地值直接拼到 base URL 后面，不解析 `~/`（`~/device` 会得到 `https://host~/device`）。检查在 `Freeze()` 的其他装配检查之前运行。`Freeze()` 之后再改写这些字段，或从不调用 `Freeze()` 的装配，不受此检查覆盖。不以 `~` 开头的值（如 `//host`、`/\host`、`https://…`）不在检查范围内。

### 不支持挂在子路径下

wicket 须挂在主机的根路径。用 `http.StripPrefix` 挂在 `/auth` 之类的子路径下，或由代理去掉前缀再转发时，端点能应答，但 discovery 中的端点地址与登录后的返回地址都不带前缀，client 与浏览器会访问到不存在的地址。与其他应用共用域名的部署，请给 wicket 单独的主机名。

- `IssuerUri` 可以带路径，端点仍在根路径。此时 client 会访问 `<issuer>/.well-known/openid-configuration`，须由代理转到 `/.well-known/openid-configuration`。
- `SetDPoPExternalBaseUrl` 里的路径只影响 DPoP 的 `htu`，不能用来支持子路径。

## 推送授权请求（PAR）

RP 先从后端把授权参数推送给 PAR 端点，换得不透明的 `request_uri`，浏览器只带 `client_id` 与 `request_uri` 访问 authorize（RFC 9126）。默认关闭。

### 启用

```go
cfg := root.ServerConfig()
cfg.SetPushedAuthorizationRequestStore(memory.NewMemoryPushedAuthorizationRequestStore())
cfg.SetPushedAuthorizationDataProtectionProvider(hostProvider) // 不得为默认实现
cfg.EnablePushedAuthorizationRequests(pushedauth.Options{RequestUriLifetime: 90 * time.Second})
cfg.Freeze()
```

`EnablePushedAuthorizationRequests` 在 `Freeze()` 之后调用、或任一时长为负时 panic；`PushedAuthorizationRequestsEnabled()` 查询，`PushedAuthorizationRequestsOptions()` 返回补齐默认值后的选项。启用后两条 PAR 缝为特性条件必需（见[存储持久化接入指南](./storage-persistence-guide.md#注入-par-存储与-par-数据保护)）。

| `pushedauth.Options` 字段 | 默认 | 含义 |
|------|------|------|
| `RequestUriLifetime` | 60s | 入口有效期，即推送响应的 `expires_in`；首次访问 authorize 时判定 |
| `InteractionGracePeriod` | 10min | 交互往返宽限：入口有效期内进入 authorize 的请求，登录 / 同意往返可延续到 入口有效期 + 宽限 |
| `RequireForAllClients` | false | 全局强制 PAR：所有 client 只能经 PAR `request_uri` 访问 authorize；discovery 宣告 `require_pushed_authorization_requests: true`（`EnableAuthorizeEndpoint` 关闭时 PAR 两键都不宣告） |
| `Clock` | 容器的 `services.SystemClock` | 判定时限用的时钟 |

零值时长取默认值。

client 元数据（`models.ClientPushedAuthorizationMetadata`，嵌入 `models.Client`）：

| 字段 | 含义 |
|------|------|
| `RequirePushedAuthorizationRequests` | 该 client 只能经 PAR 访问 authorize（RFC 9126 §6）。PAR 未启用时该 client 配置无效：`FindClientById` 返回 `storage.ErrInvalidClientConfiguration` |
| `RequestUriLifetime` | 该 client 的入口有效期（秒），大于 0 时取代全局值；0 用全局值；负值为配置无效 |

### 端点契约

`POST /connect/pushedauthorization`，`application/x-www-form-urlencoded`，参数只读请求体。

1. 非 POST → 405；非表单 → 415。
2. 客户端认证与撤销端点同一组合（client secret、`private_key_jwt`、mTLS）。认证基础设施不可用 → 500 固定体；认证失败 → `invalid_client`（带 `Authorization` 头时 401，否则 400），响应带 `Cache-Control: no-store` 等禁止缓存的头。
3. 请求体的 `client_id` 与已认证 client 不一致（或出现多个）→ 400 `invalid_request`；缺省时补入。剔除 `client_secret`、`client_assertion`、`client_assertion_type`。
4. 按 authorize 同等规则校验（`Push` 阶段，含 redirect_uri 预注册、scope、PKCE、`request` 对象）；`request_uri` 出现即 `invalid_request`。失败 → 400 `{"error","error_description"}`（描述为空时省略 `error_description`）；基础设施失败 → 500。
5. 成功 → **201**，`Content-Type: application/json`，`Cache-Control: no-cache, no-store`：

```json
{"request_uri": "urn:ietf:params:oauth:request_uri:…", "expires_in": 60}
```

存储的是剔除认证参数后的原始表单（不是合并 `request` 对象后的结果），载荷经 PAR 数据保护缝保护。

### authorize 端的解析

- `request_uri` 以 `urn:ietf:params:oauth:request_uri:` 开头即按 PAR 句柄解析，**不会**进入 `request_uri` 远程抓取；PAR 未启用时直接 `invalid_request_uri`。
- 记录缺失、属于其他 client、时限已过或载荷无法还原 → `invalid_request_uri`，记录不消费；存储故障 → `server_error`。
- 解析成功后，推送的参数作为工作集参与全部后续校验；外层 URL 上的其他参数被忽略。校验后的请求在 `PushedRequestUri` / `PushedParameters`（`validators/models.PushedAuthorizationRequestValues`）中携带展开结果，`Raw`、登录 / 同意的 returnUrl 与 `AuthorizationParametersMessageStore` 中只有 `client_id`、`request_uri`、`par_entry_receipt`（以及 wicket 内部的 `suppressed_prompt` 与 `login_entry_receipt`，后者见「[重新登录](#重新登录)」）。因此交互页经 `GetAuthorizationContext` 取得的 `messages.AuthorizationRequest.Parameters` 也只有这组最小参数，不含推送的授权参数（该类型没有 `PushedParameters` 字段）；交互页应读取 `AuthorizationRequest` 的类型化字段（`Client`、`RedirectUri`、`PromptModes`、`ValidatedResources` 等），需要原始推送参数的宿主代码改读校验后请求的 `PushedParameters`。
- **两种时限与进入回执。** 首次进入按入口有效期判定，通过后签发 `par_entry_receipt`（PAR 保护器保护的回执，绑定 `request_uri` 与进入时间）随 returnUrl 往返；callback 与 `OidcReturnUrlParser` 只有带有效回执时才按保留期判定，无回执或回执无效一律按首次进入判定，所以直接访问 callback 绕不过 `expires_in`。交互宽限默认 10 分钟，短于登录回执的 30 分钟：用户在登录页或注册页停留更久，回来时得到 `invalid_request_uri`，不会再送登录页。注册或登录可能较久的部署应调大 `pushedauth.Options.InteractionGracePeriod`。
- **一次性。** 交互往返期间只读取用。authorize 向 client 产出响应（授权码或错误重定向）时，先重新加载 client，再原子取出记录；授权码只在取出成功后签发。并发中落败或 client 已不存在 → `invalid_request`、不签发授权码；取出的其他故障 → 5xx。登录、同意、自定义交互重定向不消费。
- 未经 PAR 的请求：client 要求 PAR 或 `RequireForAllClients` 时 → `invalid_request`。

### 阶段输入（破坏性签名改动）

`validators.AuthorizeRequestValidator.Validate(ctx, values, subject, phase)` 新增 `phase validators.AuthorizeRequestPhase`：`AuthorizeRequestPhaseEntry`（零值，authorize 端点）、`AuthorizeRequestPhaseInteractionReturn`（authorize callback 与 `OidcReturnUrlParser`）、`AuthorizeRequestPhasePush`（PAR 端点）。validator 不按端点推断阶段。

### 回收

核心不清理过期记录；宿主定期调用 `PushedAuthorizationRequestStore.RemoveExpired(ctx, cutoff)`。

## DPoP（RFC 9449）

client 在 token 请求上用 `DPoP` 请求头出示 proof（用自己私钥签名的 JWT，头部带公钥 `jwk`），签发的 access token 绑定到该公钥（`cnf.jkt`），被窃取后没有私钥就无法使用。默认关闭；本版覆盖 token 端点、authorize / PAR 的 `dpop_jkt` 预绑定、PAR 请求所带的 `DPoP` 头（RFC 9449 §10.1，见下文"`dpop_jkt` 预绑定"）、可选的服务端 nonce（token、PAR、userinfo 共用），userinfo / introspection 对绑定 token 的处理，以及资源端 JWT Bearer handler（`auth/jwt`）的 DPoP 校验（见下文"资源端 JWT Bearer handler"与 [外部提供者指南 · JWT Bearer 的 DPoP 校验](./external-providers-guide.md#dpop-校验rfc-9449)）。

### 启用

```go
cfg := root.ServerConfig()
cfg.SetReplayRegistry(hostRegistry) // 重放登记端口，启用后为条件必需
cfg.EnableDPoP(dpop.Options{SigningAlgorithms: []string{"ES256", "PS256"}})
cfg.Freeze()
```

`EnableDPoP` 是唯一开关（`EndpointsOptions` 没有对应开关），在 `Freeze()` 之后调用会 panic；`DPoPEnabled()` 查询，`DPoPOptions()` 返回补齐默认值后的选项。启用后重放登记端口缝为特性条件必需（见[存储持久化接入指南](./storage-persistence-guide.md#重放登记适配器)）；选项不合法时 `Freeze()` panic。

| `dpop.Options` 字段 | 默认 | 含义 |
|------|------|------|
| `SigningAlgorithms` | `clientassertion.SupportedSigningAlgorithms()`（RS/PS/ES 256/384/512） | 接受的 proof 签名算法，只能是该集合的子集，不得重复；`none` 与 `HS*` 永远不接受 |
| `ProofLifetime` | 60s | `iat` 之后 proof 仍被接受的时长，上限 10 分钟 |
| `ClockSkew` | 60s | 判定 `iat` 与服务端 nonce 的时钟偏差容忍，上限 10 分钟。零值与其他字段一样取默认值 60s，因此无法配置严格的零偏差（最小可配 1ns）。高安全档位下为 10 到 60 秒 |
| `RequireNonce` | false | 要求 token、PAR、userinfo 三个端点的每个 proof 携带服务端 nonce（见下文"服务端 nonce"）；开启后 nonce 密钥缝为条件必需 |
| `NonceLifetime` | 5 分钟 | nonce 签发后被接受的时长，不得为负，上限 10 分钟；只在 `RequireNonce` 时起作用 |

client 元数据（`models.ClientDPoPMetadata`，嵌入 `models.Client`）：

| 字段 | 含义 |
|------|------|
| `RequireDPoP` | 该 client 的 token 请求必须带 proof（对应 RFC 9449 §5.2 的 `dpop_bound_access_tokens`）。DPoP 未启用、或该 client 同时 `AllowAccessTokensViaBrowser` 时，该 client 配置无效：`FindClientById` 返回 `storage.ErrInvalidClientConfiguration`，token 请求按无效 client 失败，不会降级为 Bearer |

### token 端点契约

启用后 token 端点按以下顺序处理（DPoP 未启用时完全不读 `DPoP` 头）：

1. **签发 nonce**（仅 `RequireNonce`，且请求带 `DPoP` 头）：生成新 nonce 写入 `DPoP-Nonce` 响应头，此后无论成功失败响应都带它。
2. **proof 无状态校验**（先于客户端认证；PAR 端点用同一校验，见下文"`dpop_jkt` 预绑定"）。请求带 `DPoP` 头时：只能有一个头字段，值为三段紧凑 JWS；头部 `typ` 为 `dpop+jwt`（大小写不敏感）、`alg` 在配置集合内、`jwk` 为与 `alg` 密钥类型相符的公钥（含私钥成员 `d`/`p`/`q`/`dp`/`dq`/`qi`/`oth`/`k` 即拒绝）、不得出现 `crit`；签名用头部 `jwk` 验证；claims 须有 `jti`（不超过 256 字节）、`htm`（等于请求方法）、`htu`、`iat`（不早于 now − `ProofLifetime` − `ClockSkew`，不晚于 now + `ClockSkew`）。任一不符 → 400 `invalid_dpop_proof`。`ath` 本版不校验；`nonce` 只在 `RequireNonce` 时读取（若出现须为非空字符串、不超过 512 字节，否则 `invalid_dpop_proof`），未开启时忽略。
3. **nonce 质询**（仅 `RequireNonce`；PAR 端点同样质询，nonce 与 token 端点互认）：proof 未带 `nonce`，或 nonce 不被接受（过期、伪造、他面签发、编码损坏）→ 400 `use_dpop_nonce`，带新 `DPoP-Nonce`。质询先于客户端认证与一切登记，不消耗授权码、断言 `jti` 或 proof `jti`，客户端用新 nonce 重做 proof 后可用同一授权码、同一断言重试。
4. **客户端认证**（既有流程，含 `private_key_jwt` 断言 `jti` 登记）。
5. **按 client 强制**：client `RequireDPoP` 而请求未带 proof → 400 `invalid_request`，描述 `DPoP proof required`。这一检查需要先知道 client，因此位于断言 `jti` 登记之后：被拒的客户端重试时需要新的断言。只在 token 端点强制：PAR 端点不要求 `RequireDPoP` 的 client 出示 proof。
6. **proof `jti` 登记**：键由 `replay.Key(replay.PurposeDPoPProof(), <proof 公钥指纹>, jti)` 生成（键不含 `htu`；三种用途 `PurposeClientAssertion`、`PurposeDPoPProof`、`PurposeCIBARequestObject` 的键互不相撞，CIBA request object 的登记见「收紧选项」表；PAR 端点与 token 端点共用同一登记空间：在 PAR 用过的 proof `jti` 不能再用于 token 请求，反之亦然；RFC 9449 §4.2 要求 `jti` 唯一，正常客户端不受影响），记录过期时刻为 max(`iat` + `ProofLifetime`, nonce 截止时刻, now) + `ClockSkew`（nonce 截止时刻 = nonce 签发时刻 + `NonceLifetime`，未要求 nonce 时不参与）。重复 → 400 `invalid_dpop_proof`；登记端口的其他任何错误 → 固定 500（`text/plain`，`Cache-Control: no-store`），既不判为重放也不放行。
7. 授权码原子取出 / refresh token 读取，随后做授权码 `dpop_jkt` 比对与 refresh token 绑定校验（见下），再签发。

一切 proof 无状态拒绝（含 nonce 质询）都发生在授权码取出之前，所以被拒的授权码可以带合法 proof 再次兑换。

**`htu` 的期望值**（token、PAR、userinfo 三个端点相同）：

- **未设置可信外部基址**（默认）：由本次请求推导，即请求的基础 URL（`ServerUrls.BaseUrl()`：scheme 由连接是否为 TLS 决定，host 取请求的 `Host`，与 issuer 推导一致）加请求路径的转义形式（`r.URL.EscapedPath()`，百分号编码按客户端发送的原样保留）；mTLS 别名路由各自成立。TLS 终止于反向代理时，wicket 看到的 scheme 为 `http`；这种部署下应设置可信外部基址（见下），或由宿主配置使请求呈现正确的 scheme 与 host。
- **设置了可信外部基址**：期望值 = 基址（去尾斜杠）+ 请求路径的转义形式，不再读请求的 TLS 状态与 `Host`。

比较时两侧都解析为 URL，scheme 与 host 按小写比较、去掉默认端口、忽略 query 与 fragment，路径（转义形式）逐字节相等，不做百分号编码规范化。

#### 可信外部基址

```go
cfg.SetDPoPExternalBaseUrl("https://as.example") // TLS 终止于代理，wicket 收到的是 http://internal
```

`(*di.ServerConfig).SetDPoPExternalBaseUrl(base string)` 声明客户端访问授权服务器所用的外部基址，`DPoPExternalBaseUrl()` 查询（未设置或 nil 配置返回 `""`，返回值已去尾斜杠）。默认不设置。规则：

- 在 `Freeze()` 之后调用 panic；重复调用以最后一次为准。
- 去首尾空白后为空串表示不设置；否则必须是绝对 `http` / `https` URL、host 非空，不得带 userinfo、query、fragment，不得为 opaque 形式，违者 panic（消息含 `SetDPoPExternalBaseUrl` 与原值）。尾斜杠归一（`https://as.example/` 与 `https://as.example` 等价），拼接结果不会出现 `//`。基址可以带路径，但它只加进期望的 `htu`，不会让 discovery 与登录跳转带上前缀，见「[不支持挂在子路径下](#不支持挂在子路径下)」。
- 仅在 DPoP 启用时生效，作用于 token 端点、PAR 端点与 userinfo 端点的全部请求（`TokenHandler` / `PushedAuthorizationRequestHandler` / `UserInfoHandler` 的 `SetDPoPExternalBaseUrl`，由容器接线）。基址被原样信任，wicket 不核对请求是否真的来自该地址，宿主应保证它就是客户端所见的地址。
- 对 mTLS 别名路由同样生效：期望值为基址 + 别名自身路径（如 `https://as.example/connect/mtls/token`）。**限制**：别名使用独立主机（`MutualTls.DomainName`）时，客户端所见的别名 URL 位于另一主机，与"基址 + 别名路径"不符，这类 proof 会被拒；需要独立 mTLS 主机的部署不要设置基址，改让请求呈现正确的 scheme 与 host。
- 不影响 issuer、discovery、服务端 nonce 签发面与 `ServerUrls` 的推导，也不影响资源端 JWT Bearer handler（它用 `jwt.DPoPValidationConfig.RequestUri`）。代理部署下 issuer 与 discovery 中的端点地址仍按 wicket 收到的请求推导（如 `http://internal…`），不会随基址变成公网地址：issuer 可另行配置 `IssuerUri`；discovery 端点地址（以及未配置 `IssuerUri` 时的 issuer）可开启 [受信代理转发头](#受信代理转发头)，按代理写入的 `Forwarded` / `X-Forwarded-*` 推导 scheme 与 host。

### 绑定

- 带合法 proof 签发的 access token 带 `cnf.jkt`（proof 公钥的 RFC 7638 SHA-256 指纹，base64url 无填充）；JWT 写入 payload，reference token 写入存储副本的 `cnf` claim。响应 `token_type` 为 `DPoP`（`wicket.TokenResponseTypesDPoP`）；不带 proof 时与既有行为一致（`Bearer`）。
- 同时启用 mTLS 证书绑定时，证书绑定 client 带 proof 得到的 `cnf` 同时含 `x5t#S256` 与 `jkt`。
- **public client**（`RequireClientSecret` 为 false）带 proof 获得的 refresh token 记录 proof 公钥指纹（`RefreshToken.DPoPKeyThumbprint`，创建时写入、之后不改）。此后兑换必须带同一密钥的 proof，未带或换用其他密钥 → 400 `invalid_grant`，refresh token 记录不被更新。不带 proof 获得的 refresh token 不会被事后绑定。
- **机密 client** 的 refresh token 不绑定：兑换时带 proof 则新 access token 绑定到本次 proof 的密钥，不带则为 Bearer。

### `dpop_jkt` 预绑定（RFC 9449 §10）

DPoP 启用时，authorize 请求可带 `dpop_jkt`（`wicket.AuthorizeRequestDPoPJkt`）：DPoP 公钥的 RFC 7638 SHA-256 指纹，base64url 无填充（恰好 43 字符，规范编码，解码为 32 字节）。

- 直接请求与经 PAR 推送（推送参数或推送的 request object 中含 `dpop_jkt`，authorize 用 `request_uri`）效果相同。格式不合法 → `invalid_request`（描述 `Invalid dpop_jkt`）：直接请求显示在错误页，PAR 推送阶段返回 400 `invalid_request`，不签发授权码。
- 指纹随授权码保存（`AuthorizationCode.DPoPKeyThumbprint`，嵌入 `models.AuthorizationCodeProofBinding`）。兑换时授权码先被原子取出，再比对：请求未带 proof，或 proof 公钥指纹与之不同 → 400 `invalid_grant`，此时授权码已作废，换用正确密钥也不能再兑换。
- **PAR 请求所带的 `DPoP` 头**（RFC 9449 §10.1）：DPoP 启用时，PAR 端点按 token 端点契约第 1–3 步（签发 nonce、proof 无状态校验、nonce 质询）处理 `DPoP` 头，`htu` 为本次请求的 PAR 路由（主路由与 mTLS 别名各自成立；设置了可信外部基址时为基址 + 请求路径，见上文"`htu` 的期望值"），这些拒绝都先于客户端认证；错误响应为 PAR 的 400 JSON（`invalid_dpop_proof`、`use_dpop_nonce`），nonce 签发或校验所需的密钥源、issuer 不可用 → 固定 500。随后客户端认证（失败仍为 401 / 400 `invalid_client`，`RequireNonce` 下带新 `DPoP-Nonce`）。推送表单未带 `dpop_jkt` 时，proof 公钥指纹作为 `dpop_jkt` 写入推送参数，授权码因此绑定到该密钥；请求校验之后（已合并 request object），有效 `dpop_jkt` 与 proof 公钥指纹不同 → 400 `invalid_request`（描述 `dpop_jkt does not match the DPoP proof`，RFC 9449 未规定错误码，按 RFC 9126 §2.3 取默认码），不存储推送。`dpop_jkt` 格式不合法时先报 `Invalid dpop_jkt`。全部检查通过后才登记 proof `jti`（同 token 端点第 6 步：重复 → `invalid_dpop_proof`，登记端口其他错误 → 固定 500），再存储推送。`RequireDPoP` 的 client 在 PAR 不必出示 proof（token 端点仍强制）。请求不带 `DPoP` 头，或 DPoP 未启用时，PAR 端点不读该头，行为不变。
- DPoP 未启用时 `dpop_jkt` 被忽略：不校验格式、不写入授权码，兑换行为与既有一致。

### 服务端 nonce（RFC 9449 §8）

`dpop.Options.RequireNonce` 开启后，token 端点、PAR 端点与 userinfo 端点（DPoP 方案路径）要求每个 proof 带服务端签发的 `nonce` claim（三个端点用同一签发面，nonce 互认：token 端点质询下发的 nonce 可用于 userinfo，反之亦然）。默认关闭；关闭时这三个端点不发 `DPoP-Nonce`、不读密钥缝，行为与只启用 DPoP 时完全一致（userinfo 忽略 proof 中格式合法的 `nonce`）。

```go
keys, err := dpop.NewStaticNonceKeys(dpop.NonceKey{Id: "2026-11", Secret: secret32Bytes})
cfg.SetDPoPNonceKeys(keys) // nonce 密钥缝，RequireNonce 时为条件必需
cfg.EnableDPoP(dpop.Options{RequireNonce: true})
cfg.Freeze()
```

- **密钥缝**：`ServerConfig.SetDPoPNonceKeys(dpop.NonceKeySource)`，须在 `Freeze()` 之前调用（之后调用 panic），重复调用替换。`RequireNonce` 开启而未注入，或密钥源读取失败、返回的密钥不合法，`Freeze()` panic（文本含 `dpop nonce key`）。`AllowInMemoryFallback()` 不豁免该缝，也没有逐缝回退声明；它与全局 `dp.DataProtectionProvider` 无关。`RequireNonce` 未开启时任何代码路径都不读取该缝。
- **密钥**：`dpop.NonceKey{Id, Secret}`。`Secret` 至少 32 字节（HMAC-SHA256 密钥）；`Id` 为 1–32 字节的 `[A-Za-z0-9._-]`，且 current 与 previous 之间不得重复。`dpop.ValidateNonceKeys` 做同样的检查；`dpop.NewStaticNonceKeys(current, previous...)` 返回固定密钥源，不合法时返回错误。动态密钥源实现 `NonceKeys() (current, previous, err)`。
- **格式**：nonce 无状态、自验证，不写任何存储，不经重放登记端口。内容为签发时刻、密钥 id 与 MAC（HMAC-SHA256，域分隔串 `wicket dpop nonce v1`，签发面标识为 `authorization-server <issuer>`），base64url 无填充，最长 99 字符。签发面取 issuer 粒度：主路由与 mTLS 别名只在 issuer 相同时互认 nonce，即配置了 `IssuerUri`，或别名与主路由同源；未配置 `IssuerUri` 而别名用独立主机（`MutualTls.DomainName`）时，issuer 取请求来源，各主机各自签发 nonce，客户端在每个主机上各被质询一次。接受条件：密钥 id 在 current 或 previous 中、MAC 相符、签发面相同、签发时刻不晚于 now + `ClockSkew`、now 不晚于签发时刻 + `NonceLifetime` + `ClockSkew`。nonce 在有效期内可用于多个 proof（每个 proof 的 `jti` 仍各自登记）。
- **响应头**：`RequireNonce` 开启时，凡 token 或 PAR 请求带 `DPoP` 头，响应（成功、`use_dpop_nonce`、`invalid_dpop_proof`、客户端认证失败的 401 及其他 400）都带新的 `DPoP-Nonce`（`wicket.DPoPNonceHeaderName`）；请求不带 `DPoP` 头时与既有行为一致，不发该头。**userinfo 不同**：nonce 惰性签发，`DPoP-Nonce` 只随 401 `use_dpop_nonce` 质询下发，成功响应、其他 4xx（含 `invalid_dpop_proof`、`invalid_token`、`invalid_request`）与 500 都不带；Bearer 路径（含绑定 token 以 Bearer 出示、未绑定 Bearer 带多余 `DPoP` 头）不做 nonce 处理。nonce 签发或校验所需的密钥源读取失败、返回不合法密钥，或 issuer 无法确定 → 固定 500（同重放登记故障），不带 nonce，日志只记错误类型。
- **手工装配**：`TokenHandler`、`PushedAuthorizationRequestHandler`、`UserInfoHandler` 的 `SetDPoPNonces(*dpop.NonceSealer)` 须在 `SetDPoP` 之后调用，且 `SetDPoP` 传入的 `options.RequireNonce` 须为 true（verifier 只在 `RequireNonce` 时读取 proof 的 `nonce`），否则 panic（文本含 `SetDPoP` 或 `RequireNonce`）。经容器装配时由组合根按 `RequireNonce` 接线，三个端点共用同一密钥源与签发面。
- **多副本与轮换**：所有副本注入同一密钥源；密钥源在每次签发与校验时重新读取，动态实现可热轮换。轮换三步：① 新密钥先作为 previous 部署到全部副本；② 再切为 current；③ 旧密钥在 previous 中保留至少 `NonceLifetime` + `ClockSkew` 后移除。
- **浏览器客户端**：调用 `EnableCors` 后 wicket 会暴露 `DPoP-Nonce`（见[浏览器跨源访问](#浏览器跨源访问cors)）；由宿主处理 CORS 时，须在自己的 CORS 层加 `Access-Control-Expose-Headers: DPoP-Nonce`。
- nonce 模式下仍判 `iat` 新鲜度。RFC 9449 没有宣告 nonce 的 discovery 元数据，discovery 不变。

### 错误码

| 情形 | 错误码 |
|------|------|
| proof 无效、`jti` 重放 | `invalid_dpop_proof`（RFC 9449 §5 为 token 端点定义；PAR 端点同用） |
| PAR：有效 `dpop_jkt` 与 `DPoP` 头中 proof 的公钥指纹不同 | `invalid_request`（描述 `dpop_jkt does not match the DPoP proof`） |
| client 要求 DPoP 而未带 proof | `invalid_request`（wicket 的选择） |
| 绑定的 refresh token 未带 proof 或换用其他密钥 | `invalid_grant`（wicket 的选择，不区分两种情形） |
| 授权码带 `dpop_jkt` 而未带 proof 或换用其他密钥 | `invalid_grant`（授权码已作废） |
| `RequireNonce` 开启，proof 缺 nonce 或 nonce 不被接受 | `use_dpop_nonce`（RFC 9449 §8），响应带 `DPoP-Nonce`；token / PAR 为 400 JSON |
| userinfo：`RequireNonce` 开启，DPoP 方案 proof 缺 nonce 或 nonce 不被接受（过期、伪造、他面签发，含资源端 `resource-server …` 签发面） | `use_dpop_nonce`（401，DPoP 质询，`error_description="DPoP proof must carry the server nonce"`），带新 `DPoP-Nonce` |
| userinfo：proof 缺失 / 无效 / 重放、`ath` 不符 | `invalid_dpop_proof`（401，DPoP 质询） |
| userinfo：token 无效 / 过期 / 未绑定、指纹不符、`cnf` 畸形、证书绑定失败，或绑定 token 以 Bearer 出示 | `invalid_token`（401） |
| userinfo：`DPoP` 授权头畸形，或同时带表单 `access_token` | `invalid_request`（400） |

`DPoP-Nonce` 响应头只在 `RequireNonce` 开启时发出：token / PAR 端点在请求带 `DPoP` 头时随每个响应发出，userinfo 只随 `use_dpop_nonce` 质询发出（见上文"服务端 nonce"）。

### userinfo 与 introspection

**userinfo**（RFC 9449 §7）。DPoP 启用时 userinfo 接受 `Authorization: DPoP <access token>`（方案名大小写不敏感，`wicket.AuthenticationSchemesAuthorizationHeaderDPoP`；方案后一个或多个空格，token 非空且不含空白）。处理顺序：

1. 解析授权头：`DPoP` 后无 token、token 含空白，或同时在表单带 `access_token` → 400 `invalid_request`。
2. proof 无状态校验：与 token 端点相同的全部检查（`htm` 为本次请求方法，`htu` 为 userinfo 的 URL，推导规则同 token 端点，含可信外部基址），并要求 `ath` 为字符串且等于该 access token 的 SHA-256 摘要（ASCII 字节，base64url 无填充，`dpop.AccessTokenHash`）。缺 proof、多个 proof、`ath` 缺失 / 非字符串 / 不符 → 401 `invalid_dpop_proof`。
3. nonce 质询（仅 `RequireNonce`）：proof 未带 `nonce`，或 nonce 不被接受（过期、伪造、他面签发、编码损坏）→ 401 `use_dpop_nonce`（`error_description="DPoP proof must carry the server nonce"`），带新签发的 `DPoP-Nonce`。nonce 与 token / PAR 端点用同一签发面（`authorization-server <issuer>`），互认；资源端 `auth/jwt` 签发的 nonce（`resource-server …`）被拒。nonce 通过时其截止时刻计入第 7 步的登记过期时刻。签发或校验 nonce 时密钥源故障、issuer 无法确定 → 固定 500，不带 nonce、不返回 claims。第 1、2 步的拒绝先于本步，不读密钥源、不带 nonce。
4. token 校验（与 Bearer 相同的路径）：无效 → 401 `invalid_token`；过期 → 401 `invalid_token` 带描述 `The access token expired`；scope 不足 → 403 `insufficient_scope`。
5. 绑定比对：token 必须带 `cnf.jkt`，且等于 proof 公钥指纹（常量时间比较）。未绑定、指纹不符、`cnf` 畸形 → 401 `invalid_token`。
6. 证书绑定检查（`cnf.x5t#S256`，见 [mTLS 指南](./mtls-client-auth-guide.md#资源端校验)）：两种绑定同时存在时都须满足，否则 401 `invalid_token`。
7. proof `jti` 登记（键与过期时刻同 token 端点，nonce 截止时刻参与计算）：重放 → 401 `invalid_dpop_proof`；登记端口故障 → 固定 500（`Internal Server Error`，`Cache-Control: no-store`，日志只记错误类型），不返回 claims。
8. 返回 claims，内容与 Bearer 出示时相同。

任何拒绝（含 nonce 质询）都先于登记，被拒请求不消耗 proof `jti`，客户端用新 nonce 重做 proof 后即可重试。`RequireNonce` 关闭时 userinfo 只判 `iat` 新鲜度，proof 中格式合法的 `nonce` 被忽略；开启时格式不合法的 `nonce`（空串、非字符串、超长）在第 2 步按 `invalid_dpop_proof` 拒绝。

**质询头**：DPoP 方案路径上的一切 4xx（含 `use_dpop_nonce`），以及 DPoP 启用时绑定 token 以 Bearer 出示的拒绝，都只带一个头值

```
WWW-Authenticate: DPoP error="<code>"[, error_description="<desc>"], algs="<配置的算法，空格分隔>"
```

并带 `Cache-Control: no-store`，无响应体。`invalid_dpop_proof` 为 401，其余错误码的状态码同 Bearer（`invalid_request` 400、`insufficient_scope` 403、其他 401）。

**绑定 token 不得以 Bearer 出示**（RFC 9449 §7.2）：带 `cnf.jkt` 的 token 以 `Authorization: Bearer` 或表单 `access_token` 出示，且 token 本身校验通过时，回 401 `invalid_token`（有无 `DPoP` 头都一样）；`cnf` 畸形（不是对象或 JSON 损坏、`jkt` 不是非空字符串、多个 `cnf`）同样拒绝。这一拒绝在 token 校验之后判定：token 无效、过期或 scope 不足时，仍按既有方式回校验器给出的错误（如 403 `insufficient_scope`）。DPoP 启用时发上述 DPoP 质询，未启用时用既有 Bearer 结果。`cnf` 可以是对象（`map[string]any` 或 `map[string]string`），也可以是适配器往返后的对象 JSON 文本（`string`、`json.RawMessage` 或 `[]byte`），这几种形态等价；其他 Go 类型，或解析不出 JSON 对象的文本（损坏、`null`、数组、空），按畸形拒绝。未绑定的 token 以 Bearer 出示时行为不变，请求所带的 `DPoP` 头被忽略。

DPoP 未启用时 userinfo 不识别 `DPoP` 方案（与此前一致，按缺少 Bearer token 回 401），也不解析重放登记端口。

**未出示 Bearer 或 DPoP access token**（没有这两种方案中任一种的 `Authorization` 头，也没有表单 `access_token`；如只带 `Authorization: Basic …` 或其他方案）：DPoP 启用时回 401，`WWW-Authenticate` 按序带两个值

```
WWW-Authenticate: Bearer realm="wicket", error="invalid_token"
WWW-Authenticate: DPoP algs="<配置的算法，空格分隔>"
```

（RFC 9449 §7.1：资源同时接受两种方案时并列质询；DPoP 值不带 `error`，算法列表为空时为裸 `DPoP`），缓存头与 Bearer 结果相同（`Cache-Control: no-store, no-cache, max-age=0`、`Pragma: no-cache`），无响应体，不带 `DPoP-Nonce`。**行为变化**：此前只回 Bearer 质询。DPoP 未启用时仍只回 Bearer 质询。

**introspection**：active 响应对绑定的 token 返回 `cnf`（`{"jkt":"<指纹>"}`，与证书绑定并存时同时含 `x5t#S256`），JWT 与 reference token 一致；未绑定 token 不含 `cnf`。响应不含 `token_type`。reference token 的 `cnf` 取自存储副本的 `cnf` claim：存为对象时原样返回；存为字符串且能解析为 JSON 对象（适配器往返后的 JSON 文本）时，作为对象返回，与存为对象时相同；存为原始 JSON 字节（`[]byte` 或 `json.RawMessage`，与 userinfo 侧接受的形态一致）且能解码为 JSON 对象时，作为对象返回；存为非 nil 的 `map[string]string`（userinfo 同样接受该形态）时，作为对象返回，空 map 为 `{}`；字符串或字节不能解码为对象（数组、损坏、`null`、标量、普通字符串、空）时响应省略 `cnf`、其余部分照常返回，并记一条 Warn `Introspection response omits a cnf claim that is not a JSON object`，只带 Go 类型名（`type`），不记 cnf 原文；JWT 自身携带的字符串 `cnf` 按同样方式读取；`cnf` 被省略后，响应在资源方看来与未绑定 token 的响应相同（userinfo 则拒绝此类 token，401 `invalid_token`），宿主应修正适配器而不是依赖这一点。其他类型（nil、nil 的 `map[string]any` 或 `map[string]string`、数组、数字、布尔等）同样省略 `cnf` 并记同一条 Warn，适配器应改为交回 `map[string]any` 或对象的 JSON 文本；JWT 自身携带的此类 `cnf`（如 `null`、数组）同样处理，省略后在资源方看来同样与未绑定 token 相同。

### 资源端 JWT Bearer handler

用 wicket 自带 JWT Bearer handler 保护 API 的资源服务器，经 `jwt.NewDPoPValidation(jwt.DPoPValidationConfig{...})` 构造校验对象并挂到 `jwt.Options.DPoP` 上开启；不读 `ServerConfig`、不经容器注册（资源服务器多半不是授权服务器进程）。开启后 handler 接受 `Authorization: DPoP <access token>`，校验 proof（含 `ath`、`htm`/`htu`、`iat`，nonce 模式下另判本资源签发的 nonce）、`cnf.jkt` 匹配与 `jti` 防重放；绑定 token 以 Bearer 出示被拒。错误码与质询头同 userinfo（`invalid_dpop_proof`、`invalid_token`、`invalid_request`），nonce 模式另有 `use_dpop_nonce` 与 `DPoP-Nonce`；未出示 token 时回两个质询 `Bearer realm="wicket", error="invalid_token"` 与 `DPoP algs="…"`，质询头值与缓存头与 userinfo 一致；不同于 userinfo，nonce 模式下资源端另带新签发的 `DPoP-Nonce`（签发失败改写为 500）。`DPoPValidationConfig.RequireDPoP`（默认 false）开启后只接受 `DPoP` 方案：以 Bearer 出示（或经 `OnMessageReceived` 提供）的一切 token 在校验前以 `jwt.ErrDPoPRequired` 拒绝，答 401 `DPoP error="invalid_token", algs="…"`，未出示 token 时只回 `DPoP algs="…"`。`Options.DPoP` 为 nil 时可开启 `jwt.Options.RejectDPoPBoundBearerTokens`（默认 false），拒绝以 Bearer 出示的 DPoP 绑定 token（含 `cnf` 畸形 / 读不到），答 401 `Bearer realm="wicket", error="invalid_token"`，与 userinfo 在 DPoP 关闭时一致。`htu` 默认按请求推导（`scheme://Host` + 转义路径），代理部署用 `RequestUri` 覆盖；授权服务器侧的 `SetDPoPExternalBaseUrl` 对它不起作用。详见 [外部提供者指南 · JWT Bearer 的 DPoP 校验](./external-providers-guide.md#dpop-校验rfc-9449)。`Options.DPoP` 为 nil 时可开启 `jwt.Options.IncludeBearerChallenge`（默认 false；容器构造的 handler 在高安全档位下自动开启），质询 401 带 RFC 6750 `WWW-Authenticate: Bearer` 头，`IncludeErrorDetails`（`jwt.NewOptions` 默认 true）控制是否带 `error="invalid_token"` 与固定映射的 `error_description`；`TokenValidationParameters.RequireExpirationTime`（默认 false）开启后拒绝无 `exp` 的 token。默认只接受访问令牌类型，见[外部提供者指南](./external-providers-guide.md#配置选项jwtoptions)。`OnChallenge` / `OnForbidden` 在所有配置下先于写响应触发，事件调用 `HandleResponse()` 时 handler 不写响应。`Options.DPoP` 为 nil 且未开 `RejectDPoPBoundBearerTokens`、`IncludeBearerChallenge` 时质询与 403 的响应字节与此前一致。

### Discovery

DPoP 启用时 discovery 文档写入 `dpop_signing_alg_values_supported`（配置的算法列表）；未启用时不宣告。该键只由 discovery handler 写入，宿主自定义的同名条目被删除并记录告警。

## 自签令牌的头部与内容

内省、userinfo 以及接受 `id_token_hint` 的端点，拒绝头部有 `crit` 的令牌，以及内容不是恰好一个 JSON 对象的令牌，包括令牌里再套令牌。wicket 签发的令牌不受影响；用服务端的签名密钥自行签发令牌的宿主须遵守同样的要求。被拒时按无效令牌回答，记 INFO `JWT token validation error`，不会调用 `SetCustomTokenValidator` 设置的校验器。没有设置它时检查同样生效。自行用 `NewTokenValidator` 构造校验器的宿主得不到这项检查。

## 授权与同意（consent 答案）

同意页经 `InteractionService.GrantConsent`（或拒绝时 `DenyAuthorization`）记录用户对一次授权请求的答案，答案以消息形式存进 `storage.ConsentMessageStore`（默认实现为消息 cookie），由授权回调（`/connect/authorize/callback`）读取、应用后删除。

同意页应列出 `ValidatedResources.Resources` 的 `IdentityResources()` 与 `ApiScopes()`，并在 `OfflineAccess` 为真时说明离线访问。不属于任何启用中 API 资源的 scope 也在 `ApiScopes()` 里，但不带 `UserClaims`：它登记的声明要到有 API 资源列出它时才生效。

### 答案有效期（`UserInteraction.ConsentAnswerLifetime`）

`config/options.UserInteractionOptions.ConsentAnswerLifetime`（`time.Duration`，默认 0）限定答案自记录起可被回调使用的时长：

- ≤0：答案不过期（默认，与此前行为一致）。
- >0：以消息的 `Created`（Unix 秒）为起点，当前时间 ≥ `Created` + 有效期即过期，边界时刻算过期；`Created` 晚于当前时间（时钟偏差）不算过期。
- `Created` 只精确到秒（截断为 Unix 秒），过期时刻据此计算，因此答案实际可用的时长可能比配置的有效期短，最多短不到 1 秒；小于 1 秒的正有效期可能让答案刚记录就已过期。
- 过期答案按「未作答」处理：回调删除该消息，并以无答案的状态继续授权流程，与没有消息完全相同；需要同意的请求因此回到同意页，用户重新作答。过期答案即使不带 `Data` 也走这一路径，不按 `invalid_request` 处理。
- 以 `DenyAuthorization` 记录的拒绝（`access_denied` 答案）同样受有效期约束：过期后按「未作答」处理，用户被带回同意页，`access_denied` 不会送达 client。
- 未过期但不带 `Data` 的消息照旧删除并以 `invalid_request` 回错。
- 服务端校验失败（`server_error`，中间件答 500）时不判定过期，也不删除消息，与此前一致，供同一回调重试。
- `Created` 为 0（未盖章）的消息在开启有效期时一律算过期（fail-closed）。默认的 `InteractionService` 记录答案时用容器时钟盖章；宿主绕过它直接写 `ConsentMessageStore` 时须带上 `Created`（`messages.NewMessageWithCreated`），否则开启有效期后答案永远无法使用。
- 当前时间取回调 handler 的时钟：容器装配时注入容器的 `services.SystemClock`；手工构造 handler 时用 `(*handlers.AuthorizeCallbackHandler).SetClock` 注入，未注入时取系统时间（不会因缺时钟跳过检查）。不持有 options 的 handler（已弃用的 `NewAuthorizeCallbackHandler`）不判定过期。

高安全档位在宿主未设正值时把它置为 5 分钟，见「高安全档位」。

### 一次性消费的限制

答案在回调应用后即被删除：默认的消息 cookie 实现靠回调响应中清除该 cookie 的 `Set-Cookie` 完成删除，**服务端不记录答案是否已被消费**。因此一次性消费依赖浏览器遵守清除指令：

- 正常浏览器重放同一回调时 cookie 已被清除，请求回到同意页（不会复用答案）。
- 截获了 consent cookie 值的一方可以在别处重新带上该值访问同一回调，服务端无法区分，答案会再次被应用；答案的存储键由用户标识（subject）与授权参数派生，回放者须以同一用户登录并带上同一组授权参数才能命中该答案。

缓解：

- 开启 `ConsentAnswerLifetime`（或高安全档位），把截获值可被回放的窗口限定在有效期内；
- 全站使用 HTTPS：请求以 TLS 到达 wicket 时消息 cookie 带 `Secure`（消息 cookie 始终带 `HttpOnly`），降低被截获的可能；在终止 TLS 的反向代理之后，到达 wicket 的请求不带 TLS 状态，cookie 不会带 `Secure`。

## request object 与外层参数

request object 经 `request`、`request_uri` 或推送（PAR）传来时，规则相同。“外层参数”指与它一同出现在授权请求地址或推送表单里的参数。

| 情形 | 结果 |
| --- | --- |
| request object 给出了参数，空串也算 | 以 request object 为准。外层同名参数一律不用，无论是否为空、出现几次。空串等于没有给出该参数 |
| request object 中的值为 `null` 或空数组，外层没有同名参数 | 等于没有给出该参数 |
| request object 中的值为 `null` 或空数组，外层有同名参数，空值也算 | 答 `invalid_request_object`，不采用外层值 |
| 参数只在外层出现 | 采用外层值 |

- 最后一行意味着外层参数没有签名保护。**凡依赖其值的参数，client 都应放进 request object**，包括 `prompt`、`max_age`、`response_mode` 和 `resource`。
- 只在外层出现的参数若出现多次，答 `invalid_request`，其中有空值也算；`resource` 除外。检查在校验之后，自定义校验器已登记的 `jti` 不会撤回，client 改正后应使用新的 request object。
- 除 `resource` 外，参数须写成单个字符串或数字，不要写成数组。
- 数字按十进制展开读取：`max_age` 可写 `2592000`，也可写 `3000.0`。非整数、负数、布尔值和超出 64 位整数范围的值答 `invalid_request`（`Invalid max_age`）。
- 因 `null` 或空数组被拒时，回答与其他无效的 request object 相同。服务端记一条 WARN，含 `clientId` 与参数名 `parameter`，不含参数值。只有签名有效的 request object 才会走到这项检查，所以是 WARN；签名无效的记 INFO `request JWT validation failure`。
- `null` 与空数组只在 request object 是 JWS 时检查，内置的 `JwtRequestValidator` 只接受 JWS。**宿主自定义的 `validators.JwtRequestValidator` 若接受加密等其他格式，须自己处理**：成员的值为 `null` 或空数组时返回错误，否则外层的同名参数会被采用。`ServerConfig` 没有注入它的入口，只有自己构造授权请求校验器才能替换；这样做的宿主自己负责日志，它出错时 wicket 只记 INFO `request JWT validation failure`。
- 对象是服务端按 `request_uri` 抓取的，凡本文写明答 `invalid_request_object` 的情形都改答 `invalid_request_uri`，不带描述，见「[按引用取 request object](#按引用取-request-objectrequest_uri)」。

### 头部与内容

授权、PAR 与 CIBA 端点拒绝以下 request object，验签之前就检查：

- 头部有 `crit` 成员，不论取值，包括 `null` 和空数组。`crit` 列出接收方必须理解的扩展（RFC 7515 §4.1.11），wicket 不支持任何扩展。
- 内容不是恰好一个 JSON 对象。内容是另一个令牌时也拒绝；对象前后可以有空白，不能有其他内容。

回答与其他无效的 request object 相同。授权与 PAR 端点记 INFO `request JWT validation failure`，其中写明原因。CIBA 只在读取 `request` 时检查，拒绝时不记日志。

这项检查由 `RegisteredKeysRequestObjectValidator` 完成，容器里的校验器已包含它。

### 验签密钥

授权、PAR 与 CIBA 端点用同一套规则验证 request object 的签名（CIBA 只在开启 `RequireAsymmetricRequestObjects()` 或高安全档位时读取它）。按下列顺序逐把验签，前一步没有密钥验过才进入下一步，一次请求最多试 10 把，类型或算法不符的不计：

1. `ClientSecrets` 中 `kid` 相符的 JWK；request object 没有 `kid` 时，所有类型与算法相符的密钥都算，包括证书。
2. `Jwks`。
3. `ClientSecrets` 中没有 `kid` 的 JWK 与证书。
4. `JwksUri`，只在启用 private_key_jwt（`ServerConfig.EnablePrivateKeyJwt`）时抓取，不要求该 client 自己用这种认证方法。抓取失败时 request object 被拒，日志记 WARN。

`JsonWebKey` 类型的 secret 可以放一把 JWK 或一个 JWK Set；`X509CertificateBase64` 放 DER 证书的 Base64。`Jwks` 与 `JwksUri` 都登记时都不用。`kid` 不符的密钥不会被尝试。密钥的类型、曲线、`alg` 与 `use` 须与 request object 头部的 `alg` 相符；头部的 `alg` 重复或大小写不对时拒绝。过期的 secret 不参与。证书只提供公钥，不检查证书自身的有效期，要停用请设 secret 的过期时间。

`Jwks` 与 `JwksUri` 沿用 private_key_jwt 的规则：只支持 RS、PS、ES 算法，RSA 密钥须为 2048 至 8192 位，request object 带 `kid` 时密钥也须带同一个 `kid`。与 private_key_jwt 不同，这里也使用 `ClientSecrets`。抓取 `JwksUri` 默认不过滤内网地址；允许外部注册 client 时，请打开内网地址过滤（`clientassertion.Options.RefusePrivateNetworkAddresses`）。

**换钥与撤钥。** 从 `JwksUri` 撤下的密钥，在缓存期内（`JwksCacheLifetime`，默认 1 小时）仍可用于验签。没有 `kid` 的 request object 不会触发重新抓取，client 换钥后要等缓存过期才能通过。建议 client 总是带 `kid`，并在换钥时让新旧密钥并存一段时间。

**自行构造校验器。** 直接使用 `NewJwtRequestValidator` 时，既没有「头部与内容」的检查，也不按本节选择密钥。请包上 `NewRegisteredKeysRequestObjectValidator`：

```go
clock := services_impl.NewSystemClock()
// 整个进程共用一个：JwksUri 的缓存在里面。
keys := clientassertion.NewKeySource(clientassertion.DefaultOptions, clock, logger)

validator := validators_impl.NewRegisteredKeysRequestObjectValidator(
	validators_impl.NewJwtRequestValidator(options, issuerNameService, logger),
	keys,
	clock,
	false, // true 表示允许抓取 client 的 JwksUri
)
```

包上之后，密钥的选择改按本节的规则：除 `ClientSecrets` 外也使用 `Jwks` 与证书，过期的 secret 不参与，最多试 10 把。允许抓取 `JwksUri` 而 client 可由外部注册时，请把第一个参数换成返回自己选项的函数，并在其中打开 `RefusePrivateNetworkAddresses`。只收非对称签名时，再包一层 `NewAsymmetricRequestObjectValidator`。

## 按引用取 request object（`request_uri`）

默认关闭，由 `Endpoints.EnableJwtRequestUri` 开启。推送授权请求（PAR）签发的 `request_uri` 不属于此列：它不经抓取，也不受本节设置影响。要求使用 PAR 时（含高安全档位），其他 `request_uri` 一律答 `invalid_request`，不抓取。

**抓取规则**

- 地址须为 https，带主机，不带用户信息，不超过 512 字符。
- 默认只连接公网地址，按实际连接的地址检查，范围与「[动态客户端注册](#动态客户端注册rfc-7591)」中的外呼地址过滤相同；不使用环境中的代理。
- 不跟随跳转，10 秒内须完成，内容不超过 `InputLengthRestrictions.Jwt`。用户断开时停止，连接一并关闭。
- 全进程同时最多抓取 64 个，同一 client 最多 16 个，超过的立即失败。上限不可调。
- 开启 `StrictJarValidation` 时，响应的媒体类型须为 `application/oauth-authz-req+jwt`。建议 client 总是这样返回。

**回答**：抓取失败，或抓到的不是可接受的 request object，一律答 `invalid_request_uri`，不带描述。原因见 INFO 日志 `request_uri fetch failure` 与 `request JWT validation failure`；达到并发上限时为 WARN `request_uri not fetched, too many fetches are under way`，每分钟最多一条，`refused` 是其间被拒的次数。

对解密或验签失败的对象，RFC 9101 §6.1、§6.2 规定答 `invalid_request_object`。这里**有意不同**：回答不应透露某个地址有没有返回内容。经 `request` 参数或推送端点传来的对象仍按标准答 `invalid_request_object`。

**限制可抓取的地址**

抓取发生在用户与 client 认证之前，名额又有限，所以不能假定名额总是可用：用尽时，按引用的授权请求会暂时失败，可能涉及所有 client；普通参数、经 `request` 参数传来的对象和 PAR 不受影响。开启本功能时应设策略函数，只放行已登记的地址（被拒绝的地址不占名额），并在反向代理上按来源限流；要求可用性的 client 宜改用 PAR。

```go
cfg.SetJwtRequestUriPolicy(func(ctx context.Context, client *models.Client, uri string) bool {
	return slices.Contains(registered[client.ClientId], uri)
})
```

- 每次抓取前调用，早于用户与 client 的认证，可能并发。宜只查内存或缓存，须在 ctx 结束时返回，不得 panic。用整串比较。
- `uri` 是 client 送来的原值，可带片段。
- 要求登记时，在 `Discovery.CustomEntries` 中宣告 `require_request_uri_registration: true`。

默认限制只判断地址是否属于公网。本服务自己的公网地址，以及使用公网地址、但只对内提供的服务，不会因此被拒绝。部署环境中有这类服务时，用策略函数只放行需要的地址。

**内网地址、代理与自有 CA**：用 `SetJwtRequestUriHttpClient` 注入 client。

- transport 原样使用，地址不再受限，**务必同时设置上面的策略**。https、不跟随跳转、10 秒时限和并发上限仍然有效。传入 `http.DefaultClient` 也一样不受限。
- client 在设置时浅拷贝，之后再改它的字段不起作用；wicket 不修改也不关闭它。
- transport 须在请求的 context 结束时放弃，并自设拨号超时：`http.Transport` 在请求结束后仍会继续拨号。
- 直接从容器取 `services.JwtRequestUriHttpClient` 的，得到的是默认受限的实例，不含这里设的 client 与策略。

## 回调地址（`redirect_uri`）

授权请求（含 PAR）中的 `redirect_uri` 须同时满足以下各项，否则答 `invalid_request`（`Invalid redirect_uri`）。此时不会重定向到该地址：授权端点显示错误页，推送端点答 400。

- **形式**：绝对 URI，不含 `#`。`http`、`https` 地址必须有主机；其他 scheme 不要求，原生应用可用 `com.example.app:/oauth2redirect` 这样的地址（RFC 8252 §7.1）。
- **前缀**：不以 `WicketOptions.Validation.InvalidRedirectUriPrefixes` 中的任一前缀开头。这张表对宿主静态登记的 client 与动态注册的 client 同样生效，默认表、大小写和空列表的处理见「[动态客户端注册](#动态客户端注册rfc-7591)」的 `redirect_uris` 一行。宿主自己加入的前缀也算：表中有 `http:` 时，所有 `http` 地址都被拒绝，包括环回地址。`vbscript:` 总是被拒绝，与表的内容无关。因前缀被拒时记一条 Debug 日志，指出这个选项。
- **登记**：与 client 登记的某个地址完全相同。唯一的例外是环回地址的端口，见下。

**环回端口**（RFC 8252 §7.3）：登记值与请求值都以 `http://127.0.0.1` 或 `http://[::1]` 开头时，比较时忽略端口，登记值带不带端口都可以。请求中的端口须是 1 至 65535 的十进制数字；主机、路径和查询仍须逐字符相同，两个地址不能互换。这只适用于同时满足以下三项的 client：

- `RequirePkce` 为 true（默认）；
- `AllowPlainTextPkce` 为 false（默认）；
- `AllowedGrantTypes` 不含 implicit 与 hybrid。

本机任何程序都可能占用请求中的端口。满足这三项时，截获响应的程序没有 `code_verifier`，不能兑换授权码，响应里也没有令牌。其他 client 仍按端口精确比较。`localhost`、其他 127.0.0.0/8 地址和 `https` 环回地址都不适用，原生应用应登记 IP 形式的地址。

另外：

- 兑换授权码时，`redirect_uri` 须与授权请求中的完全相同，包括端口，否则答 `invalid_grant`。
- 登出后的跳转地址（`post_logout_redirect_uri`）始终精确比较。
- 原生应用应使用 `query` 响应模式。浏览器向自定义 scheme 提交表单时，应用不一定收得到表单内容。
- `response_mode=form_post` 的页面把回调地址按 HTML 属性转义后写入表单的 `action`。浏览器提交到的就是登记的地址，查询参数不变。

## 账户创建（`prompt=create`）

OpenID Connect Prompt Create 1.0 为 `prompt` 增加取值 `create`（`wicket.PromptModesCreate`）：RP 请求 OP 展示账户创建界面而不是登录界面。wicket 不带 UI，账户创建页由宿主提供。

### 配置

```go
cfg := root.ServerConfig()
cfg.SetAccountCreationUrl("/account/register") // 或 "https://accounts.example/register"
cfg.Freeze()
```

- `SetAccountCreationUrl(url)` 接受本地路径（以 `/` 或 `~/` 开头）或带主机的 `http` / `https` 绝对 URL，去掉首尾空白后保存；空值、其他形式或 `Freeze()` 之后调用都会 panic。重复调用以最后一次为准。`AccountCreationUrl()` 返回已声明的地址，未声明时为空串。
- 没有 `UserInteractionOptions` 字段或 `EndpointsOptions` 开关与之对应。

### authorize 行为

- **已配置**：`prompt` 含 `create` 的请求（无论用户是否已登录）经既有自定义重定向交互结果被送到账户创建页，地址后附 `UserInteraction.CustomRedirectReturnUrlParameter`（默认 `returnUrl`）指向 `connect/authorize/callback` 的返回 URL，参数携带方式与登录页、同意页相同（内联或经 `AuthorizationParametersMessageStore` 句柄）。返回 URL 是相对 wicket base URL 的服务器相对路径；账户创建页若声明为其他主机上的绝对 URL，须自行按 wicket 的 base URL 解析该路径，并能在 wicket 所在站点签发登录会话。账户创建页经 `InteractionService.GetAuthorizationContext(returnUrl)` 取得请求，其 `PromptModes` 含 `create`。
- **宿主页职责**：创建账户并让用户登录（签发登录会话），然后跳回 returnUrl。须原样带回 returnUrl。回到 callback 时不再进入账户创建页，注册花了多久都一样；取消仍得 `access_denied`。
- **组合**：跳转前，`prompt` 中的 `create`、`login`、`select_account` 并入 `suppressed_prompt` 随 returnUrl 往返。单独的 `create` 回来后不要求登录证据。`create login` 回来时，会话须是新登录的，否则 `login_required`；`create select_account` 回来时只需有效的登录回执，否则 `account_selection_required`。登录回执超过 30 分钟时，两者送**登录页**，不送账户创建页，见「[重新登录](#重新登录)」。`consent` 不属认证，`create consent` 回来后照常进入同意页。已配置时，`none` 与 `create`（或任何其他值）同时出现返回 `invalid_request`（`Invalid prompt`）；未配置时含 `create` 的列表先按下条拒绝。
- **未配置**：`prompt` 含 `create` 时返回 `invalid_request`，`error_description` 为 `prompt value create is not supported`，经既有 authorize 错误分发（错误页，错误消息中带回 client 的重定向地址；PAR 端点为 400）。**行为变化**：此前未知的 `create` 使整条 `prompt` 被静默忽略。
- **不认识的值**逐个忽略，认识的值照常生效，不限于含 `create` 的请求：`create foo` 等于 `create`（未配置时同样被拒绝），`login foo` 等于 `login`，全部不认识时等于没有 `prompt`。`none` 与任何其他值同时出现，包括不认识的值，返回 `invalid_request`（`Invalid prompt`）。取值区分大小写，`Login` 是不认识的值；多余的空格不算值。
- 宿主的自定义授权请求校验器（`CustomAuthorizeRequestValidator`）在这一步之前运行：列表含 `create`、不认识的值或多余的空格时，它看到的 `OriginalPromptModes` 为空，需要时应读原始参数。
- PAR：推送的 `prompt=create` 同样生效；未配置时推送端点直接返回 400 `invalid_request`。

### Discovery

已配置且 settle 后文档含 `authorization_endpoint` 时，openid-configuration 与授权服务器元数据宣告 `prompt_values_supported`（`wicket.DiscoveryPromptValuesSupported`）：`["none","login","consent","select_account","create"]`；否则不宣告。该键只由 handler 写入（组合根在已配置时调用 `(*handlers.DiscoveryHandler).ServeAccountCreation()`），宿主同名自定义条目被删除并记录告警（未配置时同样删除）。未配置且宿主没有该自定义条目时，discovery 文档不变。

## 强制满足所请求的 acr（`unmet_authentication_requirements`）

OpenID Connect Core 把 `acr_values` 视为 Voluntary claim：无法满足时 OP 应返回会话当前的 `acr`，所以默认装配照常签发授权码，不比较会话 `acr` 与请求值。宿主可以开启强制：开启后，RP 用 `acr_values` 请求的认证强度得不到满足时，client 会收到 `error=unmet_authentication_requirements`（`wicket.AuthorizeErrorsUnmetAuthenticationRequirements`，见 OpenID Connect Core Error Code unmet_authentication_requirements 1.0 §1），而不是一个静默降级的授权码。

### 开启

```go
cfg := root.ServerConfig()
cfg.RequireRequestedAcr()
cfg.Freeze()
```

- `RequireRequestedAcr()` 须在 `Freeze()` 之前调用，之后调用会 panic；重复调用幂等。`RequestedAcrRequired()` 查询是否已开启。默认关闭，关闭时行为与以往完全相同。
- 组合根据此调用 `(*responses/impl.AuthorizeInteractionResponseGenerator).RequireRequestedAcr()`。没有 discovery 键与之对应。

### 判定依据

- 请求值集合取 `acr_values`，去掉以 `idp:`、`tenant:`（`wicket.KnownAcrValuesAll`）开头的值：它们是路由提示，不是认证强度，处理方式不变。
- 会话 `acr` 取当前登录主体的第一个 `acr` claim（`wicket.JwtClaimTypesAuthenticationContextClassReference`，字符串值），没有时为空串。它由宿主在登录页签发登录会话时写入主体，这是宿主报告认证强度的唯一通道。wicket 不对 acr 排序或映射。
- 满足的条件：去掉提示前缀后没有请求值，或会话 `acr` 与某个请求值逐字相等。

### authorize 行为（仅在开启时）

- **满足**：照常进入同意判定并签发响应，不经过登录页。
- **不满足，尚未登录过**：送往登录页（step-up），宿主可借此提升认证强度后重新签发登录会话。跳转前把 `login` 并入 `suppressed_prompt`（与已有值求并、去重、保序），随 returnUrl 往返，作为「本次授权已经过一次交互登录」的标记。未登录用户在请求带 `acr_values` 时同样带上该标记；`prompt=login` 的请求本来就会抑制 `login`。
- **不满足，已经过登录页**（`suppressed_prompt` 含 `login`）：返回 `unmet_authentication_requirements`，`error_description` 为 `requested acr_values could not be satisfied`。登录页只经过一次。
- **`prompt=none`**：会话存在但不满足时直接返回 `unmet_authentication_requirements`；没有会话时仍是 `login_required`。
- 错误投递到 client 的 `redirect_uri`，遵守 response_mode（query、fragment、form_post），带 `state`（以及在开启 `EmitIssuerIdentificationResponseParameter` 且响应带签发者时的 `iss`），不进入错误页。
- 「已经过登录页」的标记只在登录回执有效时成立。返回时回执缺失或无法核实，而 `acr` 仍不满足，直接返回 `unmet_authentication_requirements`，不再送登录页；回执过期时再登录一次。
- 提升认证强度时可以保留原来的 `auth_time`：强制 acr 本身不要求重新登录。请求另带 `prompt=login` 或 `max_age` 时，它们各自判定，见「[重新登录](#重新登录)」。`claims` 请求参数不受支持，ID token 中 `acr` 的签发不变。
- PAR：推送的 `acr_values` 同样生效；返回该错误时 `request_uri` 被消费。
- 强制只作用于 authorize 端点（含经 PAR 推送的请求），不作用于 backchannel authentication（CIBA）。
- **宿主登录页职责**：登录页须经 `GetAuthorizationContext` 读取 `AuthorizationRequest.AcrValues` 并真正重新认证，签入满足要求的 `acr`；对已登录用户直接跳回 returnUrl 的登录页会让请求以 `unmet_authentication_requirements` 结束。
- `prompt=create` 的账户创建往返只抑制请求中出现过的 `create`、`login`、`select_account`。单独的 `prompt=create` 不会抑制 `login`：账户创建后 `acr` 仍不满足时照常 step-up 一次，`create` 保持抑制，不会再进注册页。`prompt=create login` 已抑制 `login`，视为已经过交互登录，此时直接返回该错误。
- client 自行携带的 `suppressed_prompt` 不起作用：首次进入时照常 step-up 一次。

## 重新登录

适用于带 `prompt=login`、`prompt=select_account`、`max_age` 或 `id_token_hint` 的请求，以及设了 `UserSsoLifetime` 的 client。

### 登录回执

授权端点把这类请求的用户送往登录页、账户创建页或其他自定义交互页时，在 returnUrl 中加入参数 `login_entry_receipt`。它是一个签名的回执，记录发起时间、发起时的会话和其余回跳参数的摘要，30 分钟内有效。用户回来时，授权端点按回执与当前会话判断是否登录过。

**登录页必须真正认证用户，再经 `auth.Service.SignIn` 写入会话，并原样带回 returnUrl。** 不要去掉不认识的参数，也不要追加参数。

### 保证

请求要求重新登录时：

- 发码时，会话的认证发生在请求发起之后，或者是发起时那个用户在发起前 60 秒内的一次更新的认证。
- 不保证认证是**为这次请求**做的：发起后因别的原因完成的登录同样算数，例如在另一个标签页登录。

`prompt=select_account` 只要求用户到过登录页，**不证明用户重新认证过**，也不证明用户作过选择。需要重新认证的 client 应使用 `prompt=login` 或 `max_age`。

会话起初就满足 `max_age` 或 `UserSsoLifetime` 的请求不经过登录页。用户在同意页停留到超龄后才作答时，会再登录一次、再同意一次。

### 回答

| 情形 | 回答 |
| --- | --- |
| 首次进入，会话不满足请求 | 送登录页；`prompt=none` 时答 `login_required` |
| 从登录页回来，仍不满足 | `login_required`，不再送登录页 |
| `prompt=select_account`，回执缺失或无法核实 | `account_selection_required` |
| 回执超过 30 分钟 | 再登录一次 |
| 回执缺失、重复、无法核实或参数被改，且仍有未满足的要求 | `login_required`；要求已满足则照常继续 |
| request object 中含 `suppressed_prompt` 或 `login_entry_receipt` | `invalid_request_object` |
| 首次进入或推送的表单中含这两个参数 | 忽略 |
| 回执签不出来，或读不到验证公钥 | 500，PAR 请求不消费，恢复后同一地址仍可用 |

PAR 请求答协议错误后即被消费，client 须重新推送。

### 拒绝日志

每次因为没有重新登录而拒绝，记一条 `Authorization request refused, the required login did not take place`：有登录会话时为 WARN，说明登录页有问题；没有登录会话时为 INFO，任何人打开这样的地址都会触发。属性 `receipt` 是回执的状态（`missing`、`repeated`、`not verified`、`issued for other parameters`、`valid`、`expired`），`reason` 是原因。日志含 `clientId`，不含用户标识、hint 与回执。

| `reason` | 宿主应检查 |
| --- | --- |
| `auth_time unknown` | 登录页调用 `SignIn` 时要写 `auth_time` |
| `auth_time not newer than the previous session` | 登录页没有重新认证，或重写票据时带回了旧的 `auth_time` |
| `auth_time before the request` | 会话在请求发起之前建立，或登录页的时钟慢 |
| `no sub` | 票据要含 `sub` |
| `no idp` | 登录页调用 `SignIn` 时要写 `idp` |
| `other user than id_token_hint` | 登录的不是 hint 指明的用户 |
| `session too old` | 会话超过 `max_age` 或 `UserSsoLifetime` |

`receipt` 总是 `missing` 时，多半是登录页或代理改写了 returnUrl。

### `id_token_hint`

- 有效的 hint 是本服务端签给该 client 的 ID Token：签名、签发者、`aud` 都相符，有字符串类型的 `sub`，长度不超过 `InputLengthRestrictions.IdTokenHint`（默认 4000）。**已过期的仍然有效。**
- 会话属于另一个用户时，送登录页一次，回来仍不是该用户则 `login_required`；`prompt=none` 时直接答 `login_required`。
- 无效的 hint 立即答 `login_required`，`error_description` 为 `id_token_hint is not valid`，不送登录页。签名密钥已从验证公钥中移除的也算无效。**client 收到该错误后，应去掉 hint 再试。**
- 推送时不验证 hint，进入授权端点时才验证。验证时的服务端故障，包括读不到验证公钥、配置了来源却没有公钥，答 500，不当作 hint 无效，PAR 请求不消费。
- 完全没有密钥来源的部署（没有启用自动密钥管理，也没有配置签名凭据存储与验证公钥存储，例如只发引用令牌）没有签发过可验证的 ID Token，任何 hint 都算无效，答 `login_required`，日志 `reason` 为 `no_validation_key_source`。
- hint 被拒时记一条 `Authorization request refused, its id_token_hint is not valid`：hint 本身无效时为 INFO；hint 由本服务端签发但没有 `sub`，或服务器没有验证密钥时为 WARN。
- 不支持加密的 hint，也不支持 `claims` 参数中指定的 `sub`。宿主若让 ID Token 的 `sub` 与会话的 `sub` 不同，hint 永远不符，须让 client 停止发送。

### 时钟

- 各实例与登录页的时钟须相差 60 秒以内。登录页的时钟慢得更多时，重新登录会被拒绝。
- 登录页时钟稍慢，而发起时没有会话或是另一个用户时，用户可能要登录两次。
- `auth_time` 只精确到秒：会话建立、发起请求、再次登录都在同一秒内时，答 `login_required`。自动化测试须间隔 1 秒。

### 签名密钥与限流

- 回执用签发令牌的签名凭据签名，用已发布的验证公钥核实，所以**每个签名密钥都要有对应的验证公钥**。共用密钥的多个实例互认，重启不失效。
- 既没有启用自动密钥管理、也没有配置签名凭据存储时（例如只发引用令牌），使用进程内的随机密钥，启动时记一条 WARN。单实例无须任何配置；重启后进行中的登录失效；多实例须配置共用的签名凭据及其验证公钥，或让同一浏览器固定到同一实例。
- 配置了来源却取不到凭据时，例如存储返回空，这类请求在送往登录页之前就答 500，不会改用进程内密钥。
- 知道 client 标识的人都能让授权端点签一次名。应在授权端点前按来源限流，并用 ES256 或 RSA-2048；用远程签名服务时，注意它与签发令牌共用配额。
- returnUrl 因回执变长：RSA-2048 签名时，普通请求约 900 个字符，带 request object 的约 1500 个。对长度敏感的部署可用 `AuthorizationParametersMessageStore`。

自行构造 `AuthorizeInteractionResponseGenerator` 的宿主，须调用 `RecordLoginEntry`，并用 `NewAuthorizeLoginEvidenceValidator` 包装请求校验器，否则没有上述保证。没有任何密钥来源的，另须对该校验器调用 `ServeWithoutValidationKeySource`，否则带 hint 的请求答 500。

### 表单大小

端点最多读取 1 MiB 的表单，超出答 413，响应体为空，发生在客户端认证之前，已关闭的端点也一样。用 `ServerConfig.SetMaxFormBodySize` 可设为 128 KiB 至 10 MiB。调大 `InputLengthRestrictions.Jwt` 时请确认表单上限仍够用。动态注册使用 JSON，另有自己的 1 MiB 上限。前置中间件用 `http.MaxBytesReader` 设更小的上限时同样答 413；它若先解析了表单，须自己限制大小。

## 登录票据的声明

宿主以缺省登录方案调用 `auth.Service.SignIn` 时，wicket 在写 cookie 之前核对主体的第一个身份。登录到其他方案（例如外部登录的临时 cookie）不受影响。

| 声明 | 宿主写了 | 宿主没写 |
| --- | --- | --- |
| `sub` | 须为非空字符串 | 返回 `server.ErrSignInWithoutSubject`，不写 cookie，不建会话 |
| `auth_time` | 须为正的秒数，且不晚于现在一天以上，否则返回 `server.ErrSignInAuthenticationTime`；统一为 `int64`，有多个时取第一个 | 当前没有会话：补当前时间。同一用户的会话：沿用原来的时间，原来没有就不写。另一用户的会话，或读取会话出错：不写 |
| `idp` | 原样保留 | 身份的认证类型等于已注册的外部方案名时填该名，否则不写 |

补齐作用于副本，不改宿主传入的对象。没有写 `auth_time` 时，采用的处理记一条 DEBUG 日志。

宿主职责：

- **刚认证过就写当前时间。不经认证而重写票据（例如改了角色）、恢复“记住我”会话时，必须带回原来的 `auth_time`。** wicket 分不清“记住我”与真正的登录：当前没有会话又没写时间，会补当前时间。
- 同一请求内先登出再登录时，也要自己写 `auth_time`：请求里的旧 cookie 仍在，可能沿用旧会话的时间。
- 写明 `idp`：本地登录写 `local`（`wicket.LocalIdentityProvider`），外部登录写外部方案名。wicket 不会自动填 `local`。

```go
now := time.Now()
local := models.NewLocalUser(models.WithLocalUserSubjectId("alice"))
local.AuthenticationTime = &now
local.IdentityProvider = wicket.LocalIdentityProvider
user, err := local.CreatePrincipal()
```

没有这些声明的会话：

- `auth_time` 未知：没有时限要求的请求照常签发，令牌不带该声明；带 `max_age` 的请求或设了 `UserSsoLifetime` 的 client 送登录页，宿主仍不写则 `login_required`。
- `idp` 未知：不满足任何限制。请求用 `acr_values` 指定了 `idp`，或 client 设了 `IdentityProviderRestrictions`、关闭了 `EnableLocalLogin` 时，送登录页一次，仍未知则 `login_required`。
- 只写 `sub` 的宿主，首次登录照常得码；但用户已登录时，`prompt=login` 与 `max_age=0` 总是 `login_required`。

## 第三方发起登录（OpenID Connect Core §4）

OpenID Connect Core 1.0 §4 允许第三方（门户、OP 侧入口页等）把用户送到 RP 的登录发起端点，由 RP 向 OP 发起认证请求。wicket 不新增协议端点、路由或 discovery 宣告；它在 client 模型上登记该端点，并提供让宿主构造、发起这次跳转的函数（包 `thirdpartylogin`）。

### client 元数据

- `Client.InitiateLoginUri`（内嵌结构 `models.ClientThirdPartyLoginMetadata`）对应 OpenID Connect Dynamic Client Registration 1.0 §2 的 `initiate_login_uri`。空串表示未登记，配置合法。
- 非空时须能解析（含 query 可解析为参数对）、为绝对 URI、scheme 为 `https`（大小写不敏感）、host 非空（`models.IsAbsoluteHttpsUri`）；不满足即 client 配置无效：经 `storage.ClientStore` 读取返回 `storage.ErrInvalidClientConfiguration`（`extensions.IsClientRejected` 为 true），与其他 client 元数据规则同在 `ClientConfigurationValidator`、同在读路径 fail-closed。该规则不依赖任何特性开关，静态 client 列表与宿主注入的 client store 都适用；没有允许 http 的开关。
- 装配期：`SetClients` / `SetClientsProvider` 登记的静态 client 列表在 `ServerConfig.Freeze()` 时即被检查，任一 client 的 `InitiateLoginUri` 非空且不满足上述判定即 panic，文本含该 client id（只检查这一字段）。宿主注入的 client store 在装配期不可见，仍由读路径拒绝。
- 动态客户端注册（RFC 7591）可登记该元数据（`initiate_login_uri`），规则同上，由同一校验器检查；经 RFC 7592 读取时回显、更新时按同一规则重新检查，见「动态客户端注册（RFC 7591）」。

### 发起

```go
mux.HandleFunc("/portal/start", func(w http.ResponseWriter, r *http.Request) {
	err := thirdpartylogin.Initiate(w, r, "rp-client", thirdpartylogin.Parameters{
		LoginHint:     "alice@example.com",
		TargetLinkUri: "https://rp.example/app",
	})
	if err != nil {
		// 响应未被写入，宿主自行处置（错误页、404 等）
	}
})
```

- `thirdpartylogin.Initiate(w, r, clientId, params)` 须在 wicket 请求作用域内运行（宿主 handler 位于 `hosting.ScopeMiddleware` 与 `Server.UseWicket()` 之后）。它经作用域内的 `storage.ClientStore`（即带配置校验的 store）用 `extensions.FindEnabledClientById` 读取 client，`iss` 取自 `services.IssuerNameService.GetCurrent()`，成功时返回 `302 Found`，`Location` 为发起 URL，带 `Cache-Control: no-store`。
- `thirdpartylogin.BuildInitiationUrl(client, issuer, params)` 是纯构造：在登记 URI 的 query 上设置 `iss`、`login_hint`、`target_link_uri`；登记 URI 自带的其他参数原样保留，这三个同名参数一律被替换，空的可选参数不出现（登记 URI 自带的同名值也被去掉）。query 按 `url.Values.Encode` 排序，例如登记 `https://rp.example/login?tenant=a`、issuer `https://op.example`、hint `alice` 得到 `https://rp.example/login?iss=https%3A%2F%2Fop.example&login_hint=alice&tenant=a`。
- 只产出 GET 形态；不提供自动提交表单的 POST 形态（Registration §2 要求 RP 同时接受两者）。
- `iss` 必须是带 host 的 https URL（Core §4 的 MUST）。未配置 `IssuerUri` 时 issuer 取当前请求的 origin，在 http 上运行的开发环境会因此报错；须配置 https 形式的 `IssuerUri` 才能使用发起能力；部署在终止 TLS 的反向代理之后时，也可开启 [受信代理转发头](#受信代理转发头) 让 origin 取代理转发的 `https` scheme。
- `target_link_uri` 非空时须为带 host 的绝对 http 或 https URL（scheme 大小写不敏感）；wicket 不限制其 origin。开放重定向防护由 RP 负责：RP 跳转前须自行校验 `target_link_uri`。
- `login_hint` 可能是邮箱或手机号，该包不写日志，错误文本中也不含它。

### 错误

出错时不写响应（头与正文皆不动），返回可用 `errors.Is` 区分的错误：

| 情形 | 错误 |
|------|------|
| 请求不在 wicket 作用域内 | `thirdpartylogin.ErrNoRequestScope` |
| client 不存在或已停用 | 包装 `storage.ErrNotFound` |
| client 配置无效（含非 https 的 `InitiateLoginUri`） | 包装 `storage.ErrInvalidClientConfiguration` |
| client 读取的其他故障 | 原样包装 store 的错误 |
| client 未登记 `InitiateLoginUri` | `thirdpartylogin.ErrNotRegistered` |
| 登记值不是绝对 https URI（仅纯构造函数直接收到未经校验的 client 时） | `thirdpartylogin.ErrInvalidInitiateLoginUri` |
| issuer 不是带 host 的 https URL | `thirdpartylogin.ErrInvalidIssuer` |
| `target_link_uri` 不是绝对 http 或 https URL | `thirdpartylogin.ErrInvalidTargetLinkUri` |

前三类 client 错误可用 `extensions.IsClientRejected` 与基础设施故障区分。

## refresh token 的消费处置

client 的 `RefreshTokenUsage` 为 `wicket.TokenUsageOneTimeOnly`（`models.NewClient()` 的默认值）时，宿主可以声明 refresh token 兑换后如何处置。默认不变：换发原地更新同一条记录、响应返回原句柄，原句柄可反复兑换。

### 配置

```go
cfg := root.ServerConfig()
cfg.SetRefreshTokenConsumption(services.RefreshTokenMarkedOnRedemption)
cfg.Freeze()
```

| 取值（`services.RefreshTokenConsumption`） | 兑换后 |
|------|------|
| `RefreshTokenKeptOnRedemption`（零值，默认） | 原地更新，返回原句柄 |
| `RefreshTokenRemovedOnRedemption` | 签发新句柄，删除旧记录 |
| `RefreshTokenMarkedOnRedemption` | 签发新句柄，旧记录保留、标记为已消费（`RefreshToken.ConsumedTime`）并记下新句柄的存储键（`RefreshToken.RotatedTo`，内嵌 `models.RefreshTokenRotation`） |

- `SetRefreshTokenConsumption` 须在 `Freeze()` 之前调用，之后调用或传入上表之外的值都会 panic，消息点名该方法。`RefreshTokenConsumption()` 查询当前声明。宿主级开关，没有 client 级设置，没有 discovery 键与之对应。
- 只作用于 `OneTimeOnly` 的 client；`TokenUsageReUse` 的 client 在任何取值下都原地更新、返回原句柄。
- 组合根在每次解析 `services.RefreshTokenService` 时读取声明，调用 `(*services/impl.RefreshTokenService).SetConsumption(consumption, clock, logger)`。

### 轮换

- 新句柄的记录继承旧记录的全部授权内容：subject、scope、resource、`SessionId`、`CreationTime`、`Lifetime`、DPoP 绑定（`DPoPKeyThumbprint`）以及本次换发的 access token（[缩小了 scope 或有 scope 撤下](#刷新时缩小-scope)时为原先保存的）。绝对方式下寿命不因轮换延长；滑动方式下本次兑换先按滑动规则延长寿命，新记录与被标记为已消费的旧记录都带延长后的 `Lifetime`（见 [refresh token 寿命](#refresh-token-寿命)）。绑定到 DPoP 密钥的 refresh token 轮换后仍绑定同一密钥。
- 写入顺序：先存新记录，再以兑换时读到的版本号更新旧记录（`UpdateRefreshToken` 的 `expectedVersion`）。存新记录失败时旧 token 原封不动，响应 5xx，client 可重试。更新旧记录时 store 报告了冲突与缺失之外的错误：标记模式下先重读旧记录，若它已以本次的新句柄标记为已消费（写入实际已生效），照常返回新句柄；否则移除新记录并响应 5xx。删除模式下无法分辨写入是否生效，一律移除新记录并响应 5xx；若写入其实已生效，旧句柄已被消费，client 须重新授权。ID token 在写回之前签发：签发失败（签名密钥不可用等）时响应 5xx，不存新记录，旧记录原样保留，client 可用同一句柄重试。
- 并发兑换同一句柄恰一个成功；其余得 `invalid_grant`，并移除各自预写的新记录（移除失败只记日志）。
- 错误契约：`services.RefreshTokenService.UpdateRefreshToken` 在记录已被兑换为新句柄，或自校验后已被撤销、删除时，返回包裹 `storage.ErrVersionConflict` 的错误；令牌端点以 `errors.Is(err, storage.ErrVersionConflict)` 判定并答 `invalid_grant`。宿主自定义 `RefreshTokenService` 须遵守此契约，否则此类兑换会被答成 5xx 而非 `invalid_grant`。
- 自定义 `RefreshTokenService` 收到的 `RefreshTokenUpdateRequest.AccessToken` 是要保存的 access token，不一定是本次签发的，也可能为 nil：该资源还没有保存过令牌，而本次[缩小了 scope 或有 scope 撤下](#刷新时缩小-scope)。为 nil 时不要读取或写入它，原样保存 `RefreshToken`，照常返回句柄。
- 删除模式下，旧记录先被标记为已消费、再删除；删除失败只记日志，留下的已消费记录出示时同样被拒。
- 标记模式下已消费的记录不会随兑换删除：同一授权每兑换一次多留一条，各条继承链首的 `CreationTime`，`Lifetime` 为被兑换时的值（绝对方式下即链首的寿命，滑动方式下为该次兑换延长后的寿命）。记录到期后与其他过期 refresh token 一样，须由宿主调用该 store 的 `RemoveExpired` 回收（wicket 不自动回收），也随按会话、按 client 删除等既有路径移除。存储容量按"每个授权在寿命内的兑换次数"估算。
- 已知限制：已消费记录过期后，只要仍在存储中，原 client 出示时照常按重放处置；一旦被宿主回收，再出示只得 `invalid_grant`，不再沿链撤销。滑动方式下已消费记录与它当时的后继同时到期，此后链上更晚签发的 token 可能仍有效。

### 不轮换时的并发刷新

原地更新的 refresh token（默认模式与 `TokenUsageReUse`）可以同时兑换，每个请求都成功并返回原句柄。后写的请求发现记录已被更新时重读一次：记录仍存在、未消费、未过期，且 client、用户、会话、scope、资源限制与 DPoP 绑定都没有变，就按成功处理，不再写入；否则答 `invalid_grant`。滑动有效期以先写入的为准。

自备的 `RefreshTokenStore` 须让 `GetRefreshToken` 读到已提交的最新记录，不要读有延迟的副本。

### 已消费 token 再次出示（RFC 9700 §4.14.2）

- `ConsumedTime` 非空的记录在任何声明下（含切回默认后）出示，都返回 `invalid_grant`；例外是下文的沿链撤销遇到存储故障或没有走完时返回 5xx。
- 出示方 client 与记录的 `ClientId` 相同时视为重放：沿 `RotatedTo` 链找到第一个仍有效的 refresh token，将其标记为已消费（不写 `RotatedTo`），迫使合法 client 重新授权。绑定了 DPoP 密钥（`DPoPKeyThumbprint` 非空）的记录，只有在请求带该密钥的 proof 时才触发撤销，否则只得 `invalid_grant`。每次撤销记一条 Warn 日志（client id，有会话时含 session id，不含句柄）。链上已签发的 access token（含 reference token）不撤销，也不按 subject 或 client 批量撤销。链遍历不限长度，遇到链接成环即停止；同一条记录的版本没有变化却连续 8 次报告版本冲突，视为存储故障，返回 5xx；版本有变化说明正被并发更新，会继续重试到 10 秒上限。撤销完成后，被重放的记录清空 `RotatedTo`，同一句柄再出示只得 `invalid_grant`，不再遍历，也不再记 Warn。
- 其他 client 出示只得 `invalid_grant`，不触发撤销。
- 删除模式下旧记录已不存在，重放只得 `invalid_grant`，无法沿链撤销。
- 撤销时遇到存储故障（缺失与版本冲突之外的错误）以 5xx 返回，不伪装成 `invalid_grant`。
- 撤销不随请求结束：对方断开或请求超时后仍继续，一次最多 10 秒。链尾正被并发刷新时一直重试到上限。没有走完时答 5xx，并记住走到的位置（被重放记录的 `RotatedTo` 改指链中更后的 token），client 以同一 token 重试时接着走，完成后答 `invalid_grant`。关闭服务器时请留出 12 秒以上的宽限期，`http.Server.Shutdown` 会等待进行中的撤销。例外：处理函数套了 `http.TimeoutHandler` 且已超时的，撤销仍在后台继续，但 `Shutdown` 不等它；进程退出时没有完成的，要等该 token 再次出示才继续。

## refresh token 寿命

refresh token 签发时记下创建时刻（`RefreshToken.CreationTime`）与按 client 配置得出的寿命（`RefreshToken.Lifetime`，以秒计，从 `CreationTime` 起算）。兑换时由核心判过期：到期时刻（`CreationTime + Lifetime`）严格早于当前时刻即为过期，等于当前时刻不算，与 store 的 `RemoveExpired` 判定式一致。过期的 token 视同不存在，令牌端点返回 `invalid_grant`；过期记录不在兑换时删除，回收仍由宿主调用 `RemoveExpired`。

| client 配置 | 到期时刻 |
|------|------|
| `RefreshTokenExpiration = TokenExpirationAbsolute`（`models.NewClient()` 默认） | 创建时刻 + `AbsoluteRefreshTokenLifetime`（默认 2592000 秒，即 30 天）；兑换不延长 |
| `TokenExpirationSliding` 且 `SlidingRefreshTokenLifetime > 0` | 签发时为创建时刻 + `SlidingRefreshTokenLifetime`（`AbsoluteRefreshTokenLifetime > 0` 时不超过创建时刻 + `AbsoluteRefreshTokenLifetime`）；每次成功兑换改写为 min(当前时刻 + `SlidingRefreshTokenLifetime`, 创建时刻 + `AbsoluteRefreshTokenLifetime`)；`AbsoluteRefreshTokenLifetime == 0` 时不封顶 |
| `TokenExpirationSliding` 且 `SlidingRefreshTokenLifetime == 0` | 同绝对方式 |

- 取值为 0 的寿命字段不设上限。两者都不设上限时记下 `Lifetime = math.MaxInt32`（约 68 年），`RemoveExpired` 不会回收它。
- 滑动方式下，自创建起经过的时间按整秒向上取整，延长后的寿命不短于滑动窗口，也不超过绝对寿命。
- 判定顺序：查不到 → 已消费（按重放处置，见上节）→ 非本 client 出示 → 补记旧记录（见下文）→ 过期。其他 client 出示过期 token 得到与出示任何他人 token 相同的 `invalid_grant`，不透露是否过期。
- 时钟：服务经 `SetConsumption` 或 `(*services/impl.RefreshTokenService).SetClock(clock)` 得到时钟时用它（组合根总会注入），未注入时用墙钟；判过期在任何情况下都生效。`SetClock(nil)` panic。只注入时钟不会开启轮换。
- `CreationTime` 为零值的既有记录（v0.7.0 之前、v0.6.1 以外的版本签发）：首次成功兑换时补记，`CreationTime` 取当前时刻，`Lifetime` 按 client 当前配置算出，随本次兑换写回；兑换在请求校验阶段被拒（scope、resource、DPoP 绑定等）时不写回；签发 access token、ID token 的失败都发生在写回之前，不写回，记录仍为零值。但在补记之前宿主调用 `RemoveExpired` 会把这类记录当作已过期删除，迁移办法见 [存储持久化指南 · 既有 refresh token 记录的迁移](./storage-persistence-guide.md#既有-refresh-token-记录的迁移)。

## 日志级别

| 级别 | 含义 | 建议 |
|---|---|---|
| ERROR | 存储、密钥、配置或宿主代码出错，服务器不能完成工作 | 告警 |
| WARN | 仍在服务，但配置要处理；或凭据被不该持有它的一方出示；或客户端等了 1 秒以上才离开 | 定期查看 |
| INFO | 请求被拒及其原因；客户端很快离开 | 排查时查看 |
| DEBUG | 成功与中间步骤，可能含用户标识与地址 | 开发时使用 |

日志不含令牌、授权码、secret 与口令。会话标识只记前 6 个字符（`sessionIdPrefix`）。日志原文不属于兼容性承诺，今后可能改变。

以下几种拒绝不是服务器出错，但仍记 ERROR，告警时请排除：

- `Expected scope {scopes} is missing in token`：API 资源内省一个不含自己 scope 的令牌，答 `active: false`。
- `Token is missing`：内省请求没有带 `token`。
- `User is not active`：用户已停用，userinfo 拒绝其令牌。
- `Token contains no sub claim`：用没有 `sub` 的令牌访问 userinfo。

客户端离开时按等待时长定级（`elapsedMs`）。时长从收到请求头算起，包括客户端上传正文的时间，所以上传慢也会使它变长。

授权回调收到的同意 cookie 解不开时，只记 INFO `Error unprotecting message cookie`，因为任何人都能发来这样的 cookie。数据保护密钥丢失、配错或各实例不一致时也只有这一条，用户会反复看到同意页。遇到同意页反复出现，请查这条日志。

没有调用 `SetLogger` 时用默认日志器：JSON 格式，写到标准输出，级别为 INFO。要看 DEBUG，须设置自己的日志器。

授权端点因请求参数拒绝，或推送的请求在签发前已被用过或删除、其客户端已不可用时，每次记一条 INFO `authorization request refused`，带 `clientId`、`error` 与 `description`。未知客户端、`id_token_hint` 无效等情形原来已有的记录仍在，所以一次拒绝可能有两条，带 `prompt=none` 与失效 hint 的轮询也是如此。`prompt=none` 时用户没有登录、用户拒绝同意，都是正常结果，不记这一条。

其他端点有些拒绝只有 DEBUG，或没有日志，原因在响应的 `error` 与 `error_description` 里，例如：

- 参数缺失、重复或出现在 URL 里；
- 推送授权请求（PAR）被拒，包括 `client_id` 与认证的客户端不符；
- 动态注册的元数据无效；
- 设备授权与 CIBA 的 scope 无效，客户端未获准使用 CIBA；
- 撤销端点不支持的令牌类型；
- 访问 userinfo 没有带令牌。

### 从 v0.27.0 升级

1. 日志器只收 WARN 以上的宿主，今后看不到请求被拒的原因。需要时改为收 INFO。
2. 按 ERROR 计数的告警会安静许多，阈值应当调低。
3. 请监视令牌端点 400、401 的数量，以及所有端点 500 的数量。secret 猜测、各实例的数据保护密钥不一致、验证密钥配错，现在主要表现为 4xx 增多，原因记在 INFO。
4. 按“级别＋原文”匹配的规则，把级别改为 INFO，或不再限定级别。
5. 读取 `sessionId` 属性的规则改读 `sessionIdPrefix`。
6. `request_uri fetch failure` 现在是 INFO。宿主自己的出站网络或代理出故障时也只有这一条，启用了 `request_uri` 的宿主请统计它的数量。
7. 验证密钥少了一把时没有 ERROR，只有 INFO `JWT token validation error`。ERROR `No validate keys` 只表示读取密钥失败。
8. 请监视内省与令牌端点的延迟，或统计带 `elapsedMs` 的 INFO。调用方的超时短于 1 秒时，存储变慢也只记 INFO。
9. 仍有几种拒绝记 ERROR，见上文清单，告警时请排除。
10. `Error unprotecting message cookie` 由 ERROR 改为 INFO，数据保护密钥丢失或配错时也是如此。排查同意页反复出现时请看这条日志。
11. 读取已记住的同意失败（`evaluating remembered consent failed`）由 WARN 改为 ERROR，因为授权请求以错误页结束。
12. `SetCustomTokenValidator` 的校验器用自己的错误正常拒绝令牌时，每次都会记一条 ERROR。请改设 `wicket.ProtectedResourceErrors` 开头的错误值，或包装它。包装时 userinfo 按那个错误回答，状态码可能是 403 或 400。

## 存储错误脱敏（DW-614）

存储端口返回的错误原文可能复述调用方交给它的句柄、会话标识、user code 或其连接信息，因此 wicket 在**调用存储端口之处**就地脱敏，之后不论怎样传递都不含原文。存储端口指 `storage` 包声明的全部接口、`session.Store`、`keymgmt.RecordStore` 与 `dynamicscheme.ProviderStore`。

- **返回的错误**：端口错误经导出函数或方法返回宿主、写入 HTTP 响应时，文本只能是「操作名 + 存储错误的 Go 类型」（`<op>: <%T>`，如 `remove online refresh tokens: *errors.errorString`），或不随存储错误变化的固定文案（如 refresh token 与 reference token 存储失败的既有固定文案）。外层可以再加前缀（如 `approve device authorization: …`），但不会出现存储错误原文。宿主替换的服务（如 `services.DeviceFlowCodeService`、`ResourceValidator`）返回的错误经 wicket 带出时同样只保留其中已脱敏的文本，或只记其 Go 类型（如 `approve device authorization: <类型>`、`resource store: <类型>`）。本文没有逐一写明的导出入口，其 `<op>` 文本见 CHANGELOG 的 DW-614 条目。
- **可解包**：两种形态都可经 `errors.Is` / `errors.As` 解包到存储原错误，宿主照旧以 `errors.Is(err, storage.ErrNotFound)` 等判断哨兵。原先直接返回存储错误（文本即原文）的入口，现在返回包装后的错误：以 `==` 比较哨兵的宿主代码须改用 `errors.Is`。
- **日志**：wicket 记录端口错误时只记 `errorType`（存储错误的 Go 类型），不记其文本；记录其他代码（helper、宿主替换的服务）返回的错误时，错误链中含已脱敏的存储错误则同样只记 `errorType`，否则记 `error`（错误文本）；日志原有的其他属性（`clientId`、`category`、`sessionIdPrefix` 等）不变。
- **既有文案不变**：下文写明的字面文本（`load session: <类型>`、`create session: <类型>`、`create session: renew session: <类型>`、`approve device authorization: get session: <类型>`、`approve device authorization: record client in session: <类型>`、`SessionGrantRevoker.Revoke` 与 `PersistedGrantService.RemoveAllGrantsAsync` 的分段文本，以及 refresh token、reference token 存储失败的固定文案）保持原样。
- **门禁**：`internal/storeerr` 的测试按类型识别每个端口调用，端口错误被直接返回、交给其他调用（`%w`、`errors.Join`、日志等）或与哨兵 `==` 比较时失败；转发型装饰器（与被调端口方法同名、接收者实现该端口，且错误原样返回、除与 nil 比较及 `errors.Is` / `errors.As` 外不作他用）自动豁免，其余豁免须写 `//storeerr:allow <理由>`。端口方法值、方法表达式不当场调用时同样报违规；`storeerr.Wrap` / `storeerr.Fixed` 的操作名或固定文案须为常量表达式。门禁另按登记表核对每个可到达端口调用的导出入口都有回显测试（`test/storeerrecho` 的回显存储让端口失败，断言返回错误与日志都不含回显内容）或写明排除理由。

## 会话主体变化时撤销原会话授权

共享设备上，用户 B 在同一浏览器会话里登录后，用户 A 先前在该会话中取得的授权仍可被后来者使用。宿主可以声明：同一浏览器会话的主体变化时，撤销原会话绑定的授权。默认关闭，关闭时行为与此前完全一致。

### 配置

```go
cfg := root.ServerConfig()
cfg.SetRevokeGrantsOnSessionSubjectChange(true)
cfg.SetSessionCookieDataProtectionProvider(hostProvider) // 开关开启即必需，不得为默认实现
cfg.Freeze()
```

- `SetRevokeGrantsOnSessionSubjectChange` 须在 `Freeze()` 之前调用，之后调用会 panic，消息点名该方法；`RevokeGrantsOnSessionSubjectChange()` 查询当前声明（nil 的 `*ServerConfig` 报告 `false`）。宿主级开关，没有 client 级设置，没有 discovery 键与之对应。
- **过期会话保留期**（`WicketOptions.ServerSideSessions.ExpiredSessionRetention`，`time.Duration`）：只在开关开启时生效，`<= 0`（默认零值）表示等于 `SessionLifetime`。开关开启时会话 cookie 的 `Max-Age` 为会话寿命加保留期，使浏览器在记录过期后仍指向原会话，见下文「同一主体重新登录沿用会话」。开关关闭时该字段不起作用，cookie `Max-Age` 仍等于会话寿命。
- **依赖 server-side sessions**（`WicketOptions.ServerSideSessions.Enabled`）。只有它开启时才有可识别的"浏览器会话"；开关开启而 server-side sessions 关闭时，请求期什么都不做——不读会话 cookie、不撤销。
- **开关开启即须注入会话 cookie 数据保护 provider**（`ServerConfig.SetSessionCookieDataProtectionProvider`），不论 server-side sessions 是否开启（`Freeze()` 不读取 server-side sessions 开关）：开关开启而未注入时 `Freeze()` panic，消息点名 `SetSessionCookieDataProtectionProvider`。注入默认实现 `services/impl.DataProtectionProvider`（只编码、不保护）时，无论开关如何 `Freeze()` 都 panic。该 provider 只用于会话 cookie，以 `di.SessionCookieProtectionPurpose` 创建 protector；容器的 `dp.DataProtectionProvider` 绑定不受影响。开关关闭时请求期不解析该缝（不调用 `Create`）；`Freeze()` 仍拒绝注入的默认实现。`AllowInMemoryFallback()` 不豁免它。`SetSessionCookieDataProtectionProvider` 须在 `Freeze()` 之前调用，之后调用会 panic。宿主 provider 须对载荷做认证（AEAD 或 MAC，不能只编码），且 `Create(purpose)` 须按 purpose 隔离密钥，否则会话 cookie 可被伪造，或被其他用途的受保护载荷冒充。
- 组合根在每次解析 `services.UserSession` 时读取声明，开启时为其装上 `(*services/impl.UserSession).SetSessionGrantRevoker(services/impl.NewSessionGrantRevoker(...), protector)`；未调用 `Freeze()` 时同样 fail-closed：开关开启而取不到合格 protector（未注入、默认实现、`Create` 返回 nil）时解析即 panic，不降级为不保护。每次解析 `services.RefreshTokenService` 时调用 `(*services/impl.RefreshTokenService).SetSessionBinding(声明)`。
- `services.UserSession` 只有一个注册，所有取用路径一致：按类型解析（`godi.GetRequired[services.UserSession]` 等）、生成容器的类型化访问器 `Root.UserSession()`、scope 的 `UserSession()` 与 `godi.GetServices[services.UserSession]`（只返回一个元素）得到同一装配，包括上述 fail-closed panic。
- 构件路径：`SetSessionGrantRevoker(revoker, protector)` 同时接收撤销器与会话 cookie protector；非 nil 的 revoker 配 nil 的 protector 即 panic；revoker 为 nil 时关闭撤销并忽略 protector。直接构造撤销器的宿主调用 `NewSessionGrantRevoker(codes, devices, refresh, reference, persisted, logger)`，参数依次为 `AuthorizationCodeStore`、`DeviceFlowStore`、`RefreshTokenStore`、`ReferenceTokenStore`、`PersistedGrantStore` 与 `*slog.Logger`；为 nil 的 store 跳过；授权码、设备码、refresh token 与 reference token 四项在日志中的条数此时记 -1（`PersistedGrantStore` 没有条数属性）。

### 会话 cookie 格式

开关关闭时会话 cookie 的值即会话标识（与此前一致）。开关开启时，会话 cookie 的值为会话标识经宿主 protector `Protect` 后的 base64url（无填充）编码；读会话 cookie 的所有路径（登录、会话恢复、`EnsureSessionIdCookie`）经同一处解码并 `Unprotect`。解码或 `Unprotect` 失败的值——包括明文的会话标识——视同没有会话 cookie：清除 cookie，不撤销、不沿用、不报错。会话标识本身（id_token 与 logout token 的 `sid`、front-channel 登出 URL）不变。

**开启开关后，此前签发的明文会话 cookie 全部失效**（视同无 cookie，下一请求清除），用户的认证 ticket 不受影响，下一次登录生成新会话。轮换 provider 密钥时，旧密钥保护的会话 cookie 同样失效，宿主若要平滑轮换，需由 provider 自身支持旧密钥解保护。

`EnsureSessionIdCookie` 与会话恢复共用一个实现，对同一请求判定完全一致，不论开关是否开启；唯一差别是它把存储失败作为错误返回，会话恢复只记日志。宿主可用它提前触发恢复并得知存储故障。判定规则：

| 请求的状态 | 会话 | 会话 cookie | 其他 |
|---|---|---|---|
| 没有已认证用户（例如不带认证 cookie 的跨站请求） | 视同无会话 | 保留 | 不读会话存储，不记日志 |
| 记录未过期，主体相同 | 采用，client 列表取自记录 | 保留 | |
| 记录未过期，主体不同 | 不采用 | 清除 | 开关开启时先撤销原会话的授权 |
| 记录不存在 | 不采用 | 清除 | 记一条 Warn（`reason=not_found`） |
| 记录已过期，开关关闭 | 不采用 | 清除 | 记一条 Warn（`reason=expired`） |
| 记录已过期，开关开启 | 见下文「过期会话的恢复」 | | |
| 读取会话存储失败 | 视同无会话 | 保留 | 记一条 Warn，只含错误类型 |

无法解保护的 cookie 一律清除。读取失败时 `EnsureSessionIdCookie` 返回 `load session: <存储错误的 Go 类型>`，过期会话续期失败时返回 `restore session: renew expired session: <存储错误的 Go 类型>`；两者都不含存储错误原文与会话标识，可经 `errors.Is`/`errors.As` 解包取回存储错误（DW-606）。

同一个 `UserSession` 实例得出结论后，恢复不再读会话存储；之后的登录仍会读一次原会话。读取失败、请求还没有已认证用户、accessor 上还没有请求都不算结论，之后再用到会话时重新判定，成功即恢复。恢复成功前经 `AddClientId` 登记的 client 只在内存里，采用会话后逐个补写进会话记录；补写失败只记一条 Warn，请求不失败，记录里已有的 client 不受影响，但该 client 的 RP 收不到登出通知。没有采用会话（例如会话属于另一用户）时不写。登记之后同一请求没有再恢复会话的，该 client 不会写入。续期失败算结论，同一请求内不重试，再次调用 `EnsureSessionIdCookie` 返回同一错误。`RemoveSessionIdCookie` 之后，本实例不再恢复刚结束的会话。`UseWicket` 为后续处理另开请求子作用域，因此它之前的宿主中间件用的是另一个实例，两边各自判定、各记日志。

### 何时判定为主体变化

请求带着会话 cookie，会话存储中该记录存在（已过期的记录也算：会话存储的读方法须照常返回过期记录、过期由核心判定，见 `sessiontest` MUST `ExpiredRecordStillReadable`、`ExpiredRecordStillListedBySubject`，内置内存会话存储即如此；若所用存储读时回收过期记录，过期会话视同不存在，不撤销也不沿用），记录的主体非空，而新主体非空且与之不同。判定发生在两处，用同一判定：

- 登录：`UserSession.CreateSessionId` 在生成并写入新会话（或沿用原会话，见下文）之前，以新登录的主体判定 cookie 指向的原会话。撤销不依赖新会话创建成功。
- 恢复（含 `EnsureSessionIdCookie`）：请求的已认证主体与会话 cookie 的记录主体不符时，先判定、撤销，再照旧清除会话 cookie。原会话已过期时同样先比主体（见下文「过期会话的恢复」）；匿名请求不读会话存储、不撤销、保留 cookie。

同一主体重新登录、首次登录（无会话 cookie）、原记录不存在，都不撤销任何东西。同一请求内对同一原会话至多撤销一次。

### 同一主体重新登录沿用会话

server-side sessions 开启时，同一主体在同一浏览器重新登录沿用原会话，**不依赖本节的开关**：重新认证（例如 `prompt=login`、`max_age`）之后，此前登录的 RP 仍在同一会话里，登出时照常收到通知。`UserSession.CreateSessionId` 读出会话 cookie 指向的记录（每次登录只读一次会话存储），记录存在、主体非空且等于本次登录的主体时沿用原会话标识，不生成新会话。记录已过期时，开关开启仍沿用，开关关闭则新建会话。沿用时：

- 返回的会话标识（进入 id_token 与 logout token 的 `sid`）不变；cookie 重新写出（同一会话标识；开关开启时为其受保护句柄，字节是否相同取决于宿主 provider），以刷新 `Max-Age`。会话标识不随重登轮换。
- 经 `session.Store.RenewSession` 原子续期原记录（沿用已过期的记录时同样续期）：`Renewed` 置为当前时刻，`Expires` 置为当前时刻加一个会话寿命（`ServerSideSessions.SessionLifetime`）；其他字段保持存储中的当前值（不以读出时的副本整条写回），不删除、不撤销任何东西。
- 续期后记录的 `ClientIDs`（含读出之后、续期之前经 `AddClientID` 并发加入的 client）成为本次请求的 client 列表，登出通知（front-channel 与 back-channel）覆盖首次登录及此后加入该会话的全部 client。
- 续期失败（`RenewSession` 返回 `ErrSessionNotFound` 以外的错误）时 `CreateSessionId` 返回错误，登录失败，不写会话 cookie，也不退回新建会话：那样会使此前登录的 RP 都收不到登出通知。此时宿主的认证 cookie 可能已经写入，应提示用户重试，不要当作密码错误；未过期的原会话在下一请求照常恢复。错误文本为 `create session: renew session: <存储错误的 Go 类型>`，只含存储错误类型、不含其原文（原文可能复述会话标识），可经 `errors.Is`/`errors.As` 解包取回存储错误。新建会话时 `CreateSession` 失败同样只返回 `create session: <存储错误的 Go 类型>`，同样可解包（DW-606）。
- 认证信息不属于会话：`amr`、`acr`、`idp` 取自宿主本次写入的认证 ticket，重新登录后签发的令牌用新值。`auth_time` 也取自该 ticket；宿主没有写时沿用原会话的时间，不当作重新认证，见「[登录票据的声明](#登录票据的声明)」。记录的 `Created` 仍是首次登录的时刻，宿主可据此限制会话总时长。

开关开启时，A 登录、A 重新登录、B 再在同一浏览器登录，A 此前各次登录取得的授权都随该会话撤销。

以下情形生成新会话标识，新会话的 client 列表从空开始：

- 没有会话 cookie、记录不存在、记录主体为空或主体不同。
- 读取原记录失败（`ErrSessionNotFound` 以外的错误）：登录照常继续，记一条 Warn，只含错误类型。此前登录的 RP 可能收不到登出通知。
- 原记录在读出后、续期前被删除：不重建记录，已读到的 client 列表丢弃，记一条 Warn。开关开启时，绑定原会话标识的授权不再随之后的换人登录撤销。
- 本请求已在同一 `UserSession` 实例上结束会话（`SignOut` 缺省登出方案或 `RemoveSessionIdCookie`），即使请求仍带着原 cookie。要强制更换会话标识的宿主可先 `SignOut` 再 `SignIn`；原会话的 RP 不在新会话里，须先走完登出通知。

server-side sessions 关闭时没有会话 cookie 与记录可读，每次调用都生成新标识。

**对宿主的要求与限制**（不论开关）：

- **登出须按缺省登出方案调用 `SignOut`**（或调用 `RemoveSessionIdCookie`），使会话 cookie 一并清除。登出不删除会话记录；只清认证 cookie 的宿主，同一用户下次登录会沿用已登出的会话，RP 会再次得到同一个 `sid`，把已登出的 `sid` 记入拒绝表的 RP 会拒绝这次登录。登出尚未投递完通知时，若有仍带原 cookie 的登录并发完成，刚完成的登录也可能随之被 RP 登出。
- **换人登录不通知前一用户的 RP**：前一用户在各 RP 的会话仍然有效，同一浏览器的后来者可能直接用到它们；开关开启也只撤销 OP 侧的授权。宿主应在换人前先走 end-session。
- **各 idp 映射出的 `sub` 不得在 OP 内重复**：沿用只比较 `sub`，不核对 idp；换一种登录方式而 `sub` 相同即视为同一用户。
- **重新登录不会结束旧会话，反而会续期**：改密或疑似被盗之后要结束旧会话的宿主，应显式删除会话记录，并让旧的认证 ticket 失效。
- 开关关闭时会话 cookie 是会话标识明文，重新登录也不会替换浏览器里已有的、属于同一用户另一处的会话 cookie：两处会话会合并，一处登出会通知两处的 RP，有效期互相延长。cookie 不是认证凭据，合并不会给出身份、令牌或会话内容。开关开启时 cookie 是受保护句柄，不能由 `sid` 构造。
- 两个标签页都没有会话 cookie 而同时首次登录时，仍各建一个会话，后写入的 cookie 生效，另一个会话的 RP 收不到通知。

**过期会话的 cookie 与记录在保留期内留存。** 沿用过期会话与撤销都要求浏览器在记录过期后仍带着指向原会话的 cookie，且记录仍在存储中。开关开启时：

- 会话 cookie 仍只在登录时写出（`CreateSessionId` 新建或续期），`Max-Age` 为 `SessionLifetime + ExpiredSessionRetention` 秒（保留期 `<= 0` 时取 `SessionLifetime`，即默认为两倍会话寿命）；记录的 `Expires` 仍为登录时刻加一个会话寿命。
- **过期会话的恢复**：已认证请求恢复会话（`restore`，以及 `EnsureSessionIdCookie`）时遇到过期记录，先比主体，再决定 cookie。都不删除记录。
  - 主体相同且仍在保留期内（当前时刻早于 `Expires + 有效保留期`，有效保留期即 `ExpiredSessionRetention`，`<= 0` 时取 `SessionLifetime`）：续期并采用该会话，与同一主体重新登录的续期相同——`Renewed` 置为当前时刻，`Expires` 置为当前时刻加一个会话寿命，其余字段不变；cookie 重新写出（`Max-Age` 为会话寿命加保留期）；本请求的会话标识为原会话标识，client 列表为续期后记录上的 `ClientIDs`（续期经 `RenewSession` 原子完成，不覆盖并发加入的 client）。因此保留期内的 authorize 签发的授权带原 `sid`、绑定原会话（此后换人登录随会话撤销），client 登记到原会话记录上；end session 拿到原 `sid` 与 client 列表，通知 RP（回调 iframe 校验会话时记录已续期、未过期）。会话随已认证使用滑动续期。不记 `reason=expired` 的 Warn。带该 `sid` 的 access token 在记录过期后、浏览器下一个已认证请求续期会话之前，经 userinfo 或内省校验被判无效；那个请求续期之后又被判有效。续期失败（`RenewSession` 返回 `ErrSessionNotFound` 以外的错误）时不采用、保留 cookie，记一条只含错误类型的 Warn；`restore` 场景请求不失败（视同无会话），`EnsureSessionIdCookie` 返回包装错误。
  - 主体相同但已越过保留期（浏览器本应已丢弃 cookie，只有重放旧 cookie 才会到这里）：不采用该会话（本请求视同无会话，不登记 client）、保留 cookie，记一条 Warn（`reason=expired`，不含会话标识）。此后直到下一次登录，该浏览器的每个已认证请求在恢复会话时都会读一次会话存储，并各记一条这样的 Warn。
  - 主体不同：先撤销原会话的授权，再清除 cookie，记一条 Warn（`reason=expired`，不含会话标识）。
- `Coordinator.ValidateSession`（带 `sid` 的 access token 经 userinfo 或内省校验时调用）判定会话过期时只返回无效，**不删除记录**。这一条不分开关，对所有宿主生效：过期记录只由宿主调用 `DeleteExpired` 回收。未过期且 `Renewed` 与当前时刻相差满一分钟时，经 `session.Store.TouchSession` 只盖 `Renewed`；不满一分钟时不写，所以 `Renewed` 最多落后一分钟，按它清理闲置会话的宿主要多留一分钟。已删除的会话由 `GetSession` 发现：它读缓存或落后的副本时，已删除的会话最长一分钟内仍可能判有效，因此须从主库读，见[存储契约要点](./storage-persistence-guide.md#存储契约要点)。写入时不整条写回记录，因此不覆盖同一会话上并发经 `AddClientID` 加入的 client，也不回滚并发 `RenewSession` 写入的 `Expires`；满一分钟而调用 `TouchSession` 时，若记录在读出后已被并发删除（返回 `ErrSessionNotFound`），判无效；不满一分钟时，从主库读的下一次校验才判无效。

开关关闭时 cookie `Max-Age` 等于会话寿命，恢复会话遇到过期记录照旧清除 cookie 并记 Warn，与此前一致。

会话 cookie 不是认证凭据：沿用要求 cookie 指向的记录主体等于本次已认证的登录主体。会话标识对 RP 公开（`sid`），但开关开启时 cookie 值是宿主密钥保护的句柄，不能由公开的 `sid` 构造：持有他人 `sid` 者把自己浏览器的会话 cookie 设为该 `sid` 再登录，cookie 视同不存在，既撤销不了他人会话的授权，也沿用不了他人会话，登录生成新会话。句柄只经 HttpOnly cookie 出现，泄露面等同认证 cookie；持有他人有效句柄的浏览器上换人登录，撤销该会话的授权（正是本功能的语义），同一主体重登只续期自己的会话。

**残余限制：**

- 撤销与沿用只覆盖浏览器仍带着会话 cookie、且会话存储中仍有记录（过期与否不论）的会话。以下情形不覆盖，此后另一用户登录不撤销原会话绑定的授权，同一用户登录生成新会话：
  - 浏览器清除了 cookie（用户手动清除、隐私模式结束等）。
  - 换一个浏览器（或设备）登录：会话按浏览器识别，新浏览器没有指向原会话的 cookie。
  - 宿主调用 `DeleteExpired` 的 `cutoff` 早于保留期，即晚于 `now − ExpiredSessionRetention`：记录在 cookie 失效前被回收。`cutoff` 应不晚于 `now − ExpiredSessionRetention`。
  - 保留期短于 refresh token 寿命（包括寿命不限的 client）：cookie 过了 `SessionLifetime + ExpiredSessionRetention` 被浏览器丢弃后，原会话签发的 refresh token 仍可兑换，换人登录不再撤销它们。会话记录过期前一刻签发的 refresh token 比 cookie（于登录时刻 + `SessionLifetime` + 保留期失效）多活约「refresh token 寿命 − 保留期」，因此宿主若要覆盖，应把保留期设为不短于 refresh token 的绝对寿命（`AbsoluteRefreshTokenLifetime`）；滑动续期（sliding）的 refresh token 每次兑换都推后到期，无法完全覆盖。默认配置不满足这一条：默认保留期等于 `SessionLifetime`（14 天），而默认 `AbsoluteRefreshTokenLifetime` 为 30 天，开关开启而其余保持默认时，会话后期签发的 refresh token 会比 cookie 活得久；要完全覆盖，宿主须把 `ExpiredSessionRetention` 设为不短于自身 refresh token 的绝对寿命。
- 核心判定过期以注入的时钟为前提：DI 装配总是注入 `SystemClock`；直接构造 `UserSession` 而不给时钟的宿主，会话恢复与 `EnsureSessionIdCookie` 不判过期，可能采用过期记录。`session.Store.AddClientID` 不判过期（由调用方先判），判定与写入之间刚过期的记录仍可能被追加一个 client（已删除的记录不会复活）。
- 原记录在读出后、续期前被并发删除时，`RenewSession` 返回 `ErrSessionNotFound` 且不新建记录，核心不再沿用该会话标识：登录改为新建会话（见上文），会话恢复按记录不存在处理（清除 cookie，记一条 `reason=not_found` 的 Warn，`EnsureSessionIdCookie` 返回 nil）。

### 撤销什么

对原会话标识依次调用 `AuthorizationCodeStore.RemoveAuthorizationCodesBySession`、`DeviceFlowStore.RemoveDeviceCodesBySession`、`RefreshTokenStore.RemoveRefreshTokensBySession`、`ReferenceTokenStore.RemoveReferenceTokensBySession` 与 `PersistedGrantStore.RemoveAll`（只设 `SessionId` 的过滤），每个 store 各一次。未兑换的凭证（授权码、设备码）先于它们兑换后可能派生的 refresh token 与 reference token 删除。原会话之外的会话不受影响；会话存储中的原会话记录不删除；用户同意（`UserConsentStore`）不受影响。会话标识为空时绝不调用任何删除。

- 开关开启后，新建的 refresh token 记下签发它的会话（`RefreshToken.SessionId`，取自同次签发的 access token 的 `sid`）；轮换（见上节）的后继继承它，所以轮换后的 refresh token 同样随会话撤销。由于 refresh 请求沿用 refresh token 的会话，开关开启后经 refresh 换出的 access token 也带 `sid`。带 `sid` 的 access token 在 wicket 自身的校验路径（userinfo、内省）中受 server-side session 协调约束：会话记录过期或不存在时被判无效。因此开关开启后，即便是 `offline_access` 的 refresh token，换出的 access token 也只在其签发会话存续期间能通过这些端点。
- **开关开启之前签发的 refresh token 不带会话标识，不会被按会话撤销。**
- 已签发的 JWT access token 不撤销，在到期前仍然有效。
- 在该浏览器会话中批准的设备授权流（device flow），其换出的 refresh token 同样带该会话标识，随会话一并撤销。
- 已批准但尚未兑换的设备码随会话撤销：宿主在验证页调用 `DeviceFlowInteractionService.Approve` 时传入的会话标识写入设备码记录（`DeviceCode.SessionId`），`DeviceFlowStore.RemoveDeviceCodesBySession` 按它删除记录（设备码与用户码一并删除），设备随后轮询得 `invalid_grant`。宿主传空串批准的设备码不带会话标识，不随会话撤销。开启 server-side sessions 时，会话不存在、已过期或其主体与批准主体不符的会话标识在批准时被丢弃（见下文 `DeviceFlowInteractionService`），这样批准的设备码同样不带会话标识，不随会话撤销；由它兑换出的 refresh token 也不带会话标识，同样不随会话撤销。

### 失败语义

- 五个 store 互不短路：某个 store 删除失败，其余照样调用；所有错误以 `errors.Join` 汇总，记一条 Warn 日志（点名失败的 store 与错误类型）。返回的错误每个失败 store 一段 `<store 名>: <存储错误的 Go 类型>`（store 名为 `authorization codes`、`device codes`、`refresh tokens`、`reference tokens`、`persisted grants`，多段按上述顺序以换行连接），不含存储错误原文（原文可能复述会话标识），仍可经 `errors.Is` / `errors.As` 解包到每个 store 的原错误（DW-609）。
- 读取原会话失败（`session.ErrSessionNotFound` 之外的错误）记 Warn，不撤销。
- 撤销或读取失败都不阻断新用户登录，不改变 `CreateSessionId` 的返回值。
- 成功时记一条 Info 日志，含各 store 删除条数与原记录主体。日志不含会话标识全值（只记前 6 个字符）、任何句柄或令牌值。

## 登出时撤销在线 refresh token

浏览器会话经 end-session 登出后，该会话内签发的在线 refresh token（`AuthorizedScopes` 不含 `offline_access` 的 refresh token）默认仍可兑换。宿主可以声明：登出时撤销该会话的在线 refresh token。默认关闭，关闭时行为与此前完全一致。

```go
cfg := root.ServerConfig()
cfg.SetRevokeOnlineRefreshTokensOnLogout(true)
cfg.Freeze()
```

- `SetRevokeOnlineRefreshTokensOnLogout` 须在 `Freeze()` 之前调用，之后调用会 panic，消息点名该方法。`RevokeOnlineRefreshTokensOnLogout()` 报告生效值 = 声明值 ∨ `HighSecurityProfileEnabled()`（nil 的 `*ServerConfig` 报告 `false`）：开启高安全档位即开启本项，档位下显式声明 `false` 不能关闭它。宿主级开关，没有 client 级设置，没有 discovery 键与之对应。
- 不新增任何 `Freeze()` 前置条件或注入缝，**不要求**会话 cookie 数据保护 provider（`SetSessionCookieDataProtectionProvider`）；已开启高安全档位的宿主升级后无须改装配。
- **创建时绑定**：生效时，只有 `AuthorizedScopes` 不含精确元素 `offline_access` 的 refresh token 在创建时记下签发会话（`RefreshToken.SessionId`，取自同次签发的 access token 的 `sid`）；含 `offline_access` 的不记（`offline_access_extended` 这类只含该文本的 scope 不算离线）。同时声明了 `SetRevokeGrantsOnSessionSubjectChange` 时，含 `offline_access` 的 refresh token 照旧按该开关记下会话（绑定条件为「主体变化撤销 ∨（本开关 ∧ 不含 `offline_access`）」）。轮换的后继继承会话标识。开关生效前签发的 refresh token 不带会话标识，不会被撤销。与「会话主体变化时撤销原会话授权」相同，记下会话的 refresh token 换出的 access token 带 `sid`，在 wicket 自身的校验路径（userinfo、内省）中受 server-side session 协调约束；已开启高安全档位的宿主升级后，宿主写入的在线 refresh token 即按此绑定。
- **撤销时机**：撤销在浏览器加载 end-session 回调 iframe（`/connect/endsession/callback`）时发生，与 back-channel logout 投递同一入口：回调只读一次登出上下文，上下文创建超过 300 秒时既不撤销也不投递；否则先撤销、再输出页面、最后投递 back-channel logout。撤销与投递互不依赖：back-channel 服务缺失时照样撤销。
- **需要 server-side sessions 且会话登记过 client**（`WicketOptions.ServerSideSessions.Enabled`）：否则登出页不提供回调 iframe，也就不撤销。以下情形同样什么都不撤销：浏览器没有加载回调（页面被关闭、iframe 被拦截）；会话不经 end-session 结束（过期、被宿主删除）；登出上下文创建已超过 300 秒。
- **会话校验**：撤销前对登出上下文做与 back-channel logout 相同的会话校验——会话存在且未过期、上下文的 subject（如有）与会话一致、上下文中至少一个 client 登记在该会话上；不通过则不撤销，按 back-channel 同样的方式记 Warn。wicket 自建的登出上下文带 subject（见[宿主登出页](#宿主登出页)）；有已登录用户时，其中的会话标识取自 `UserSession` 为本次请求已认证用户采纳的会话——会话 cookie 指向的记录主体与已认证用户不符时，该会话不被采纳，因此持有他人 `sid` 者把自己的会话 cookie 改成该 `sid` 再登出，登出上下文也带不上他人的会话标识。上述会话校验另外挡住伪造或过期的上下文。
- **撤销什么**：调用 `RefreshTokenStore.RemoveOnlineRefreshTokensBySession(ctx, sid)` 一次，只删该会话中不含 `offline_access` 的 refresh token；离线 refresh token、其他会话、无会话标识的 refresh token、授权码、reference token、持久化授权与会话记录都不受影响。已签发的 JWT access token 不撤销，在到期前仍然有效。
- **内置签发不受影响**：内置签发只在请求含 `offline_access` 时才发 refresh token，这些 token 都带 `offline_access`，不会被绑定、也不会被撤销。本开关只作用于宿主自定义服务、扩展授权（extension grant）或迁移数据写入的在线 refresh token。
- **失败语义**：store 删除（`RemoveOnlineRefreshTokensBySession`）不随请求取消（`context.WithoutCancel`）；此前的登出上下文读取与会话查询仍用请求的 context，请求取消时可能不撤销。删除失败记恰好一条 Warn（只记错误类型与会话标识前 6 个字符），回调照常渲染（200 HTML），back-channel logout 照常投递；成功记一条 Info，含删除条数。
- 构件路径：组合根在每次解析 `*handlers.EndSessionCallbackHandler` 时读取生效值，生效时调用 `SetOnlineRefreshTokenRevoker(services/impl.NewLogoutRefreshTokenRevoker(refresh, sessions, clock, logger))`；每次解析 `services.RefreshTokenService` 时调用 `(*services/impl.RefreshTokenService).SetOnlineSessionBinding(生效值)`。`(*services/impl.SessionGrantRevoker).RevokeOnlineRefreshTokens(ctx, sessionId)` 是不做会话校验的底层删除，refresh store 为 nil 或会话标识为空时什么都不做；删除失败时它与 `(*services/impl.LogoutRefreshTokenRevoker).RevokeOnlineRefreshTokens` 都返回 `remove online refresh tokens: <存储错误的 Go 类型>`（logger 为 nil 时同样如此），不含存储错误原文（原文可能复述会话标识），可经 `errors.Is` / `errors.As` 解包；Warn 只记 `errorType` 与 `sessionIdPrefix`（DW-611）。

## 按用户撤销授权

`services.PersistedGrantService.RemoveAllGrantsAsync(ctx, subjectId, clientId, sessionId)` 撤销一个用户授出的全部授权，或只撤销他授给某个 client 的授权。适用于停用账号、更改凭据、用户自己取消某个应用的授权。

```go
grants := godi.GetRequired[services.PersistedGrantService](root)
if err := grants.RemoveAllGrantsAsync(ctx, subjectId, "", ""); err != nil {
    if errors.Is(err, services.ErrInvalidRevocationScope) {
        // 参数错误：什么都没有删除，重试无用。
    }
    // 其余错误：可能有剩余，用相同参数再次调用。
}
```

### 参数

| `subjectId` | `clientId` | `sessionId` | 行为 |
|-------------|------------|-------------|------|
| 非空 | 空 | 空 | 撤销该用户的全部授权 |
| 非空 | 非空 | 空 | 撤销该用户在该 client 上的授权 |
| 空 | 任意 | 任意 | 返回 `services.ErrInvalidRevocationScope`，不调用任何 store |
| 任意 | 任意 | 非空 | 同上 |

参数按原样精确比较，不裁剪空白、不转换大小写。用户取主体的第一个 `sub` 声明。只按 client 或只按会话撤销时改用：

- `services/impl.ClientGrantRevoker`：按 client，用于已删除的 client。**它不删除设备码**，对仍启用的 client 使用时，已批准的设备码还能兑换。
- `services/impl.SessionGrantRevoker`：按会话，见「[会话主体变化时撤销原会话授权](#会话主体变化时撤销原会话授权)」。
- `storage.PersistedGrantStore.RemoveAll`：只清理宿主自己写入的持久化 grant。

### 撤销什么

按固定顺序删除：用户同意、授权码、设备码（连同用户码）、CIBA 请求（包括尚未批准的）、refresh token、reference access token、持久化 grant。同意最先，否则静默授权请求还能凭它取得新的授权码；未兑换的码与 CIBA 请求先于兑换后产生的令牌；refresh token 先于 reference token，这样与撤销同时进行的续期要么被拒，要么其交付的令牌随后也被删除（前提是存储满足[存储契约要点](./storage-persistence-guide.md#存储契约要点)中按用户删除 refresh token 的可串行化要求）。refresh token 的删除会重复，直到连续两轮没有删到记录，最多 8 轮。

撤销之后：未兑换的授权码与设备码、CIBA 请求（不论原来处于什么状态）、refresh token 在令牌端点得 `invalid_grant`；宿主此后批准已撤销的 CIBA 请求会得到 `storage.ErrNotFound`；reference token 内省得 `active=false`，userinfo 拒绝；需要同意的 client 再次征求同意。

### 失败语义

- 七个 store 互不短路，也不回滚。返回的错误按上述顺序每个失败的 store 一行：`<store 名>: <存储错误的 Go 类型>`（store 名为 `user consents`、`authorization codes`、`device codes`、`backchannel authentication requests`、`refresh tokens`、`reference tokens`、`persisted grants`），不含存储错误原文，可经 `errors.Is` / `errors.As` 解包。refresh token 在 8 轮内没有删净时为 `refresh tokens: removal did not settle`；手工构造服务时漏给的 store 为 `<store 名>: store is not configured`，其余 store 照删。
- 用相同参数再次调用是安全的，只会补删剩余的记录。
- 参数校验通过后，删除不随 `ctx` 取消，**调用方设的截止时间也不起作用**；超时须由 store 自己限定。
- 成功记一条 Info，失败记一条 Error 并附 `failures`。日志含 `subjectId`、指定时的 `client_id` 与端口报告的删除条数，不含存储错误原文、句柄或用户码；参数错误不记日志。
- 手工构造用 `services/impl.NewPersistedGrantService(codes, devices, requests, refresh, reference, consents, persisted, logger)`；从组合根或请求作用域取得的服务使用服务器的同一组 store。

### 管不到什么

- **JWT access token**：没有服务端状态，到期前仍然有效。需要立即失效的 API 应使用 reference token 或较短的 JWT 寿命。
- **登录与服务端会话**：用户仍处于登录状态，浏览器可以立即发起新的授权请求。
- **主体不是该用户的 CIBA 请求**：CIBA 请求按其主体的第一个 `sub` 匹配（`BackchannelAuthenticationRequest.GrantSubjectId()`），不看 `SubjectId` 字段。以下请求按真实用户标识撤销时匹配不到，撤销仍返回 nil：
  - 发起时没有主体的请求（自定义校验器没有给出用户）：要到宿主在批准时写入 `Subject`（经决定服务的 `Approve`，或直接改存储）之后才能匹配。推荐由校验器在发起时就给出用户。
  - 声明了 `AllowLoginHintAsSubject()`，而 `login_hint` 不是用户标识（如邮箱）的请求。
  - 由 v0.19.0 及更早版本的默认校验器写入的请求，其 `sub` 是 hint 原文；由这类请求签发的 refresh token 与 reference token 同样匹配不到。处理办法见 `CHANGELOG.md` 的 Upgrading。
- **已签发的 ID Token**：撤销不使其失效，client 仍可用它作 `id_token_hint` 发起新的 CIBA 请求，但须用户再次批准。要连发起也阻止，须停用用户，见「[CIBA 认证请求的提示](#ciba-认证请求的提示)」。
- **已提交、尚未使用的同意答案**：只要登录仍有效，授权回调读取它之后仍会签发授权码，用户勾选过记住时还会重新写入同意。
- **正在处理的请求**：撤销时已取出码而未写令牌的兑换、密码模式与扩展授权、已判定登录与同意而未写码的授权请求、正在提交的同意、正在批准的设备码，以及已消费请求而未写令牌的 CIBA 兑换，都可能在删除之后写入新的记录。声明了 `RefreshTokenRemovedOnRedemption` 且存储不满足上述可串行化要求时，续期也可能留下一个 refresh token。

### 宿主步骤

1. 先更改凭据，或停用账号（`ProfileService.IsActive` 返回 false）。
2. 结束该用户的登录。授权端点从宿主的认证方案取得当前用户，会话存储只用来恢复会话标识，所以必须让宿主的登录 cookie 或票据失效：
   - **启用服务端会话时**，先使登录票据失效，再调用 `session.Store.DeleteSessionsBySubjectID`。只删会话记录**不能**结束登录。删除后，带该 `sid` 的令牌不再通过 wicket 自身的校验，自行离线验签的 API 不受影响。需要 back-channel logout 时，须在删除记录之前发送。
   - **只用 cookie 登录时**，wicket 没有按用户结束登录的手段。宿主的认证处理器须能按用户拒绝旧票据，例如在票据中记录凭据版本，每次认证时比对；做不到时，只能用第 1 步停用账号来阻止新的授权请求。
   - 登录结束后，未使用的同意答案不能立即使用；但同一用户在同一浏览器重新登录并带相同授权参数时仍会命中，建议把 `UserInteraction.ConsentAnswerLifetime` 设为较短的正值。
3. 调用撤销，返回存储错误时重试。
4. 账号被盗等高风险场景，等宿主允许的最长请求处理时间过后再调用一次。第二次也会撤销用户这期间重新登录取得的授权。这一步只缩小窗口，不能保证关闭。

## 支持的授权类型（Grant Types）

| Grant Type | 说明 |
|------------|------|
| `authorization_code` | 授权码流（含 PKCE） |
| `refresh_token` | 刷新令牌 |
| `client_credentials` | 客户端凭据 |
| `urn:ietf:params:oauth:grant-type:device_code` | 设备授权流（RFC 8628），设备码先经设备授权端点获取，见下文"设备授权" |
| `urn:openid:params:grant-type:ciba` | CIBA 后端通道 |
| 扩展授权 | 实现 `ExtensionGrantValidator` 接口，经 `ServerConfig.SetExtensionGrantValidators` 注入，client 须在 `AllowedGrantTypes` 列出该类型，见「[自定义校验与扩展](#自定义校验与扩展)」。拒绝时的错误码见该节。结果带主体时，以该主体调用 `ProfileService.IsActive`（caller 为 `ExtensionGrantValidation`），用户停用答 `invalid_grant` |

> `password`（资源所有者密码）**默认不支持**：默认实现 `NotSupportedResourceOwnerPasswordValidator` 直接拒绝，宿主需经 `ServerConfig.SetResourceOwnerValidator` 注入 `ResourceOwnerPasswordValidator` 方可启用。拒绝时的错误码见「[自定义校验与扩展](#自定义校验与扩展)」。

## 自定义校验与扩展

以下实例由宿主在 `Freeze` 之前注入，之后调用会 panic。它们由并发请求共用，须并发安全；wicket 从不关闭它们，请求结束与 `Root.Close` 时都不关闭。

| `ServerConfig` 的方法 | 用途 |
|------|------|
| `SetResourceOwnerValidator` | 密码授权：核对用户名与密码。见「[支持的授权类型](#支持的授权类型grant-types)」 |
| `SetCustomTokenRequestValidator` | 令牌请求通过内建检查后再作判断，可用 `Result.CustomResponse` 给响应加字段 |
| `SetCustomAuthorizeRequestValidator` | 授权请求通过内建检查后再作判断，例如检查租户。登录或同意返回后会再次调用；使用推送授权请求（PAR）时，推送阶段也调用。设备授权与 CIBA 端点不经过它 |
| `SetCustomTokenValidator` | 服务器接受访问令牌或 ID Token 之前再作判断。设 `Error` 或返回 nil 都表示拒绝；无法判断时设 `validators.ErrUnavailable`，见下文 |
| `SetExtensionGrantValidators` | 增加授权类型。discovery 的 `grant_types_supported` 列出全部已注册的类型。含 nil，或类型名称为空、重复、由服务器自带时 panic |
| `SetUserCodeGenerators` | 按类型提供设备流的 user code，见「[设备授权](#设备授权device-authorization-endpointrfc-8628)」。含 nil 时 panic |

- 拒绝时用协议错误（`wicket.TokenErrors…`、`wicket.AuthorizeErrors…`，可包装），client 收到对应的错误码。其他错误，两个请求校验器答 `invalid_request`，扩展授权与密码授权答 `invalid_grant`。有些授权错误由错误页显示，不发给 client。
- 错误的文字既不发给 client，也不写入日志；日志只记协议错误之外的错误的 Go 类型，级别为 ERROR，并写明是哪种校验器（`custom request validator failed`、`extension grant validator failed`、`resource owner password validator failed`）。没有返回错误而把 `Result` 置空时，日志以 `left no result` 代替 `failed`。排错需要的原因请在校验器里自己记录。`Result.Description` 则原样作为 `error_description` 发给 client，密码授权还会把它写入日志，不要放内部信息；密码授权没有给出时为 `invalid_username_or_password`。
- **校验器自己出故障**（例如数据库断开）时，返回 `validators.ErrUnavailable` 或包装它的错误：`fmt.Errorf("load user: %w", errors.Join(validators.ErrUnavailable, err))`。令牌校验器设在 `Error` 上。端点答 500，client 不会误以为令牌、密码或请求无效；日志记 ERROR 与错误的 Go 类型，不含文本。上表除 `SetUserCodeGenerators` 以外的校验器，以及 `SetBackchannelAuthenticationUserValidator`，都适用。`wicket.AuthorizeErrorsServerError` 的作用相同。同时给出某个拒绝值时按故障处理，这时 `Result.Description` 不发给 client，也不写入日志。
- 只在连不上、超时等情形使用它，不要在普通的拒绝里用。用户名、`login_hint`、授权请求的参数由外人填写，**数据库因为内容不合法而报的错误**（例如编码不对、超长）也不要包装成它，否则外人能反复造成 500 与告警。请先检查输入，不合法就拒绝。
- 令牌请求校验器出故障时，授权码与设备码已经用掉，client 须重新授权；refresh token 与 CIBA 的 `auth_req_id` 仍然有效。client 重试时，client assertion、DPoP proof 与 CIBA 签名请求对象都要换新的 `jti`，原样重发会被当作重放。
- 登出请求带 `id_token_hint` 而令牌校验器出故障时，不答 500：用户仍到登出页，要确认，也不跳回 client；日志照记 ERROR。
- `validators.ErrUnavailable` 只供校验器使用。**存储适配器不要返回它**，也不要包装它，否则登出会把存储故障当作 hint 无效，而不是答 500。
- 内省答 500 表示暂时不知道：资源服务器既不要放行，也不要当作令牌失效。
- `SetCustomTokenValidator` 的校验器用 `wicket.ProtectedResourceErrors…` 拒绝（可包装），userinfo 按那个错误回答。其他 `Error` 或返回 nil 算校验器自己出错，记 ERROR `custom token validator failed` 或 `custom token validator left no result`，前者只含错误的 Go 类型，错误文本不进日志。这些情形 client 得到的都是“令牌无效”：userinfo 答 401 `invalid_token`，内省答 `active: false`。校验器无法判断时请用 `validators.ErrUnavailable`，client 才不会丢弃仍有效的令牌。
- 令牌请求校验器、扩展授权与密码授权都可以返回错误，也可以设 `Result.Error`，两种方式都拒绝请求，规则相同；把 `Result` 置空也算拒绝。两者都用时，令牌请求校验器以 `Result.Error` 为准，扩展授权与密码授权以返回的错误为准。例外：任何一处是 `validators.ErrUnavailable`，都按故障处理。
- 推送授权请求时还没有登录用户；校验器这时返回错误，推送就被拒绝。依赖用户的检查（例如用户所属的租户）须在没有用户时放行，等用户登录后授权端点再次调用时再作判断。
- 自己构造 `TokenRequestValidator` 的宿主，令牌请求校验器返回错误而没有设 `Result.Error` 时答 `invalid_request`。上面关于错误码、错误文字与空结果的处理由 `ServerConfig` 提供，不适用于直接传给它的校验器：这些校验器须自己只用协议错误，并总是留下结果。
- 令牌请求校验器运行时，授权码或设备码已被取用。拒绝之后 client 须重新授权，不能用同一个码重试。
- 用 `di.NewRoot` 装配的宿主只能替换 `ServerConfig` 有对应 `Set…` 方法的接口，其余由 wicket 提供，例如 `ClaimsService`、`TokenService`、`UserSession`、`ClientConfigurationValidator`、`RedirectUriValidator`、`ScopeParser`。本文提到宿主自己实现、包装或替换它们时，指不经 `di` 组合根、自行拼装服务的宿主。
- 要在令牌里增加用户声明，在登录时写入主体，再登记到 API 资源或身份资源的 `UserClaims`，见「[令牌里的用户声明](#令牌里的用户声明)」；要增加 userinfo 的声明，用 `SetProfileProvider` 注入 `ProfileService`。需要检查 client 配置的宿主，可在自己的 store 中先行检查。

### 从 v0.28.0 升级

- client 的 request object 头部带 `crit`、把令牌套在令牌里，或在 JSON 对象之后另有内容的，升级后被拒，没有开关，请在升级前让 client 改正。见「[request object 与外层参数](#request-object-与外层参数)」中的“头部与内容”。
- 宿主用服务端的签名密钥自行签发令牌的，令牌须没有 `crit` 头部，内容须是一个 JSON 对象，否则升级后失效。
- 宿主的校验器访问数据库或远程服务的，请在访问失败时返回 `validators.ErrUnavailable`（可包装）。不改也能运行，但故障仍会被说成令牌无效、请求无效或密码错误。
- 令牌校验器、令牌请求校验器、扩展授权或密码授权的校验器已经返回或包装 `wicket.AuthorizeErrorsServerError` 的，答复由 401、`active: false` 或 400 变为 500；令牌校验器在登出时除外。任何一种校验器把它与拒绝值一起给出的，也由拒绝变为 500。
- 从容器取 `validators.TokenValidator` 自用的宿主，请先检查返回的错误，此时结果为 nil。它不再是 `*validators_impl.TokenValidator`。`godi.GetServices` 会得到两个，请用 `godi.GetRequired`。
- 从容器取 `validators.TokenRequestValidator` 自用，或自己构造它与 `TokenValidator` 的宿主，会在 `Result.Error` 里看到 `validators.ErrUnavailable`，须自己答 500。

## 不起作用的选项

下列字段从未生效。标有"弃用"的将来会删除，请改用右栏的做法。

| 字段 | 状态 | 说明与替代 |
|------|------|------|
| `WicketOptions.ValidateTenantOnAuthorization` | 弃用，启动告警 | 不检查租户。授权请求可在 `SetCustomAuthorizeRequestValidator` 注入的校验器里检查。它不能完全替代：设备授权与 CIBA 不经过它，须在宿主的设备确认页与 `SetBackchannelAuthenticationUserValidator` 注入的校验器里另行检查 |
| `WicketOptions.LowerCaseIssuerUri` | 弃用 | 签发者按 `IssuerUri` 的写法使用，请直接写成 client 应看到的样子 |
| `Authentication.CheckSessionCookieDomain` | 弃用，启动告警 | 该 cookie 从不带 `Domain` |
| `Authentication.CoordinateClientLifetimesWithUserSession`、`Client.CoordinateLifetimeWithUserSession` | 弃用，启动告警 | 登出不因它们撤销令牌。用 `SetRevokeOnlineRefreshTokensOnLogout`，或在登出页[按用户撤销授权](#按用户撤销授权) |
| `BackchannelAuthentication.Enabled` | 弃用，启动告警 | 用 `Endpoints.EnableBackchannelAuthenticationEndpoint` 关闭 CIBA 端点 |
| `PersistentGrants.DataProtectData` | 弃用 | 不保护任何内容：授权记录按明文交给存储，存储及其备份须自行加密 |
| `Client.PairWiseSubjectSalt` | 弃用，启动告警 | 每个 client 收到的 `sub` 都相同，只支持 public 类型 |
| `Client.AlwaysIncludeUserClaimsInIdToken` | 弃用 | ID Token 总是包含已授予身份资源登记的声明 |
| `Client.ClientNotificationToken` | 弃用 | CIBA 的通知令牌随每个请求提交 |
| `GrantValidationResult.CustomResponse` | 弃用 | 在 `SetCustomTokenRequestValidator` 注入的校验器里设 `Result.CustomResponse` |
| `ClientClaim.ValueType` | 只作说明 | client 的声明一律是字符串 |
| `InputLengthRestrictions.CspReport`、`IdentityProvider`、`ExternalError` | 只作说明 | 没有对应的输入 |

标有"启动告警"的字段，设了之后 `Freeze` 各记一条 WARN `a security setting that has no effect is set`，属性 `option` 为字段名，`instead` 为替代做法，涉及 client 时带 `clientId`，不含字段的值。注入的 store 中的 client 在启动时看不到，不检查。

静态 client 的配置无效时，`Freeze` 对每个这样的 client 记一条 WARN `the configuration of a client is invalid: every request that names it is refused`，属性为 `clientId` 与 `reason`。服务器照常启动，点名该 client 的请求都会被拒绝。一次只报第一处错误，改好后重启再看。已停用的 client 与注入的 store 中的 client 不检查。

## 认证方案

| Scheme | 说明 |
|--------|------|
| `wicket`（DefaultCookie） | 主 Cookie 认证；wicket 不内置 handler，由宿主经 `ServerConfig.SetAuthenticationHandlerProvider` 提供（见 external-providers-guide「Cookie 认证方案」） |
| `wicket.external`（ExternalCookie） | 外部 IdP Cookie；handler 同样由宿主提供 |
| `Google` | Google OAuth 2.0 |
| `Facebook` | Facebook OAuth 2.0 |
| `Bearer`（JWT） | JWT Bearer 令牌 |
| `DPoP`（userinfo） | DPoP 绑定的 access token，随 `DPoP` proof 出示；仅 DPoP 启用时识别，见上文"userinfo 与 introspection" |
| `DPoP`（JWT Bearer handler） | 同上，由 `Bearer` scheme 的 JWT handler 在 `jwt.Options.DPoP` 设置时识别，见上文"资源端 JWT Bearer handler" |
| 动态方案 | 目前不可用，见[外部提供者指南](./external-providers-guide.md#动态认证方案) |

## 动态客户端注册（RFC 7591）

第三方 client 把自己的元数据 POST 给注册端点，换得 `client_id`、按需签发的 `client_secret` 与 registration access token（RAT）。默认关闭。

### 装配

协议面全部在独立子包 `github.com/gonewx/wicket/clientregistration` 中。核心（根包、`di`、`server`）不导入它，不导入该子包的宿主依赖集与行为不变；`go.mod` 不因它新增依赖。

```go
cfg := root.ServerConfig()
cfg.SetClientRegistrationStore(memory.NewMemoryClientRegistrationStore()) // 生产环境注入自己的适配器
clientregistration.Enable(cfg, clientregistration.Options{
	Admission:     clientregistration.RequireInitialAccessToken(verifyInitialToken),
	AllowedScopes: []string{"openid", "profile", "api"},
	DefaultScopes: []string{"openid"},
})
cfg.Freeze()
```

- `clientregistration.Enable` 调用 `di` 的 `(*ServerConfig).EnableClientRegistration(factory)`，`ClientRegistrationEnabled()` 是路由与 discovery 共用的读取口。`EnableClientRegistration` 在 `Freeze` 之后、factory 为 nil、重复调用时 panic；宿主应调用子包的 `Enable`，不直接调用它。
- 启用后可写 client 端口缝为特性条件必需：未调用 `SetClientRegistrationStore` 时 `Freeze` 失败，`AllowInMemoryFallback()` 不豁免。该值同时充当 `ClientStore` 缝与 CORS 的 origin 查询源，与 `SetClientStore`、`SetClients` 互斥（见[存储持久化接入指南](./storage-persistence-guide.md)）。
- `Enable` 在 `Admission` 为 nil、`DefaultScopes` 含不在 `AllowedScopes` 中的值、`Freeze` 之后、重复调用时 panic。

| `clientregistration.Options` 字段 | 含义 |
|------|------|
| `Admission` | 准入策略，必填，无默认值 |
| `AllowedScopes` | client 可注册的 scope 上限；注册请求的 `scope` 含其他值即拒绝 |
| `DefaultScopes` | 注册请求未带 `scope` 时取的值 |
| `PublicClientCors` | 默认 false。为 true 时，`token_endpoint_auth_method` 为 `none` 的 client 以其 http/https `redirect_uris` 的 origin 通过 CORS 检查（见下文 **CORS**），须同时调用 `EnableCors` 才起作用；开放注册下打开即让任何注册方能使任意 origin 通过 CORS。只在注册与更新时生效：改变开关不影响已存储 client 的 `AllowedCorsOrigins`，直到该 client 下一次 PUT 或宿主在库内改记录 |
| `RefusePrivateNetworkUris` | 默认 false。为 true 时注册与更新（PUT）检查 `jwks_uri`、`backchannel_logout_uri`、`client_uri`、`logo_uri`，并对 wicket 自建的外呼 client 开启地址过滤（见下文 **外呼地址过滤**）。高安全档位开启时不论本开关均生效 |
| `MaxRedirectUris` | 一个 client 最多登记的 `redirect_uris` 条数，默认 100；超出答 400 `invalid_redirect_uri`。负数使 `Enable` panic |

**准入策略**（`clientregistration.Admission`）：handler 从 `Authorization: Bearer <token>` 取初始访问令牌（无该头或不是 Bearer 方案时为空串）交给策略。

| 构造 | 行为 |
|------|------|
| `OpenRegistration()` | 一律准入 |
| `RequireInitialAccessToken(verify)` | 无令牌直接拒绝（不调用 `verify`）；否则由 `verify(ctx, token)` 决定 |

拒绝时返回 401（RFC 6750 §3）：无令牌只带 `WWW-Authenticate: Bearer`，令牌被拒带 `WWW-Authenticate: Bearer error="invalid_token"`。策略返回 error 时返回 500 固定纯文本体，不写存储。

**外呼地址过滤**（防 SSRF）：开放注册后，第三方注册的 URI 会成为服务端外呼的目标（`private_key_jwt` 抓取 `jwks_uri`、back-channel logout POST `backchannel_logout_uri`）。

- **生效条件**：`ServerConfig.ClientRegistrationOutboundFilteringEnabled()` = `ClientRegistrationEnabled() && (RefusePrivateNetworkUris || HighSecurityProfileEnabled())`。未启用 DCR 时外呼行为完全不变，档位单独开启也不变。`clientregistration.Enable` 在开关为 true 时调用 `ServerConfig.RefuseClientRegistrationPrivateNetworkUris()` 登记声明（宿主不直接调用；`Freeze` 之后调用 panic）。
- **拒绝范围**（`netguard.IsRefusedAddr`，注册校验与拨号器共用）：回环、RFC 1918 与 `fc00::/7`、链路本地单播与组播（含 `169.254.169.254`）、未指定地址与 `0.0.0.0/8`、`100.64.0.0/10`、`192.0.0.0/24`、`198.18.0.0/15`、`240.0.0.0/4`（含 `255.255.255.255`）、组播、`fec0::/10`，以及单个公网地址 `168.63.129.16`（Microsoft Azure 向其虚拟机提供平台服务的地址，相邻地址不受影响）；内嵌或转换为 IPv4 的 IPv6 形态 `::/96`（IPv4-compatible）、`2002::/16`（6to4）、`2001::/32`（Teredo）、`64:ff9b:1::/48` 整段拒绝；IPv4-mapped IPv6 先 `Unmap` 再判定，NAT64 `64:ff9b::/96` 与 IPv4-translated `::ffff:0:0:0/96` 按末 32 位内嵌的 IPv4 判定（公网目标照常可达）。运营者自选前缀的 NAT64 与 6rd 无法识别，网络中有这类前缀时请在网络层限制。
- **注册时**（`RefusePrivateNetworkUris` 或档位）：上述四个成员非空时必须是带主机的绝对 https URI，主机不得是拒绝范围内的字面地址，否则返回 400 `invalid_client_metadata`，描述点名该成员，不写存储；POST 与 PUT 相同。主机先去掉 IPv6 方括号、zone 与末尾点；最后一个 label 为纯 ASCII 十进制数字或 `0x` 加 ASCII 十六进制数字、而整体不是规范点分 IPv4 的（如 `2130706433`、`0x7f.1`、`127.1`）一律拒绝；含全角数字等其他字符的 label 不按数字识别。主机名（含 `localhost`）不做字面拒绝，交给拨号期过滤。`redirect_uris`、`initiate_login_uri` 不在此列；已存储的 client 不复检。与本开关无关，任何装配下（不论开关与档位）`backchannel_logout_uri`、`client_uri`、`logo_uri` 也先按 `redirect_uris` 的生效前缀表（`javascript:`、`data:` 等）拒绝（见下方成员表），该检查在本过滤之前执行。此时 http 的 `jwks_uri` 在注册时即被拒绝，即使 `clientassertion.Options.AllowInsecureJwksUri` 为 true。
- **外呼时**（只看生效值）：`PrivateKeyJwtOptions()` 置 `clientassertion.Options.RefusePrivateNetworkAddresses`，KeySource 的专用 transport 改用过滤拨号器；`BackChannelLogoutHttpClient()` 与 `BackchannelAuthenticationNotificationHttpClient()`（CIBA 通知）的默认 client 改用一个共享的过滤 transport（超时与不跟随重定向不变）。拨号器在 `net.Dialer.Control` 中检查实际连接的 `ip:port`，挡住解析到私网的名字与 DNS rebinding。被拒的抓取在 KeySource 记 `category=refused_address` 的 warn，token 端点照旧答 `invalid_client`；被拒的 back-channel logout POST 返回包装 `netguard.ErrRefusedAddress` 的错误。
- **代理**：过滤 transport 的 `Proxy` 为 nil，不读环境代理——经代理时检查只会落在代理地址上。需要经代理外呼的宿主应注入自己的 client。
- **宿主注入的 client 的 transport 不受过滤**：`SetBackChannelLogoutHttpClient` 与 `SetBackchannelAuthenticationNotificationHttpClient` 注入的 client 的 transport、`clientassertion.Options.HTTPClient.Transport` 原样使用，档位下也一样（back-channel logout 与 CIBA 通知投递时对注入的 client 另行强制不跟随重定向（`CheckRedirect`），见 Back-Channel Logout 宿主要求与「[CIBA 决定与 ping 通知](#ciba-决定与-ping-通知)」）；宿主对它们自负其责，可用 `netguard.DialContext` / `netguard.Control` / `netguard.NewTransport()` 自行装配同样的过滤。wechatverify 与 `auth/*` 的外呼不在过滤范围内。只要宿主没有注入 client，`request_uri` 的抓取总是过滤，与本开关无关，见「[按引用取 request object](#按引用取-request-objectrequest_uri)」。
- **`netguard` 包**：只依赖标准库的叶子包，导出 `IsRefusedAddr`、`IsRefusedHostLiteral`、`Control`、`NewDialer`、`DialContext`、`NewTransport` 与 `ErrRefusedAddress`。

### 端点契约

`POST /connect/register`，`Content-Type: application/json`（媒体类型参数忽略），请求体为一个 JSON 对象。

1. 方法分派见下文「方法分派」；非 JSON → 415；请求体超过 1 MiB → 413。
2. 准入策略（见上）。
3. 请求体不是单个 JSON 对象（对象之后还有任何内容也算）→ 400 `invalid_client_metadata`。值为 `null` 的成员按缺省处理；未理解的成员（含带语言标签的 `client_name#…` 等变体）一律忽略（RFC 7591 §2）。
4. 带 `software_statement` → 400 `unapproved_software_statement`（本服务器不批准任何软件声明，也不验签）。
5. 线上格式检查与元数据映射（见下表）；随后签发 `client_id`、secret 与 RAT（见第 6 条），校验器看到的 client 与读路径一致（带 `client_id` 与哈希后的 secret）；然后调用容器里的 `validators.ClientConfigurationValidator`（与运行时读取 client 时同一个校验器），不通过 → 400 `invalid_client_metadata`，`error_description` 取校验器消息。高安全档位开启时另调用 `validators/impl.HighSecurityProfileConflicts`，非空 → 400 `invalid_client_metadata`（兜住宿主替换了校验器的情况）。client 要求的特性（DPoP、PAR、`private_key_jwt`、mTLS）未启用时由校验器拒绝。
6. 签发：`client_id`、secret、RAT 都是 `crypto/rand` 的 32 字节，`base64.RawURLEncoding` 编码。secret 以 `utils.Sha256` 哈希存为 `SharedSecret`，明文只出现在响应中；RAT 只存摘要 `clientregistration.RegistrationAccessTokenDigest(token)`（SHA-256，RawURLEncoding）。`RegisterClient` 返回 `storage.ErrDuplicateHandle` 时换新 `client_id` 重试，共 3 次，仍冲突或其他存储错误 → 500 固定纯文本体。注册时间取容器的 `services.SystemClock`。
7. 成功 → **201**，`Content-Type: application/json`、`Cache-Control: no-store`、`Pragma: no-cache`。响应由存储的 `models.Client` 渲染，外加 `client_id_issued_at`（注册时刻 Unix 秒）、`client_secret` 与 `client_secret_expires_at: 0`（仅签发 secret 时）、`registration_access_token`、`registration_client_uri`。
8. 错误体为 `{"error","error_description"}`，状态 400（RFC 7591 §3.2.2），带 `Cache-Control: no-store`。

`registration_client_uri` = `{base URL}/connect/register?client_id={URL 编码的 client_id}`，与 discovery 的 `registration_endpoint` 取同一个 base URL。该 URI 即客户端配置端点，服务 RFC 7592 的读取、更新与删除，见下文「客户端配置的读取、更新与删除（RFC 7592）」。

### 元数据映射

| 成员 | `models.Client` | 规则 |
|------|------|------|
| `redirect_uris` | `RedirectUris` | 每项为绝对 URI 且不含 fragment，`http`、`https` 地址须有主机，否则 `invalid_redirect_uri`；含控制字符、空格或 `` "<>\^`{\|} `` 中任一字符亦为 `invalid_redirect_uri`，须写成百分号编码（`'` 合法，非 ASCII 字符暂不拒绝；以前登记的此类地址继续可用，下次 PUT 时须改正）；`http`、`https` 地址含用户信息（包括空的 `https://@app.example/cb`）、`http` 地址的主机不是本机环回地址亦为 `invalid_redirect_uri`，见下文「回调地址的主机」；以生效前缀表中任一前缀开头亦为 `invalid_redirect_uri`。生效前缀表为宿主 `WicketOptions.Validation.InvalidRedirectUriPrefixes`；宿主未配置（`Validation` 为 nil）、给出空列表或列表中没有非空前缀（如 `[""]`）时回落 `config/options.NewValidationOptions()` 默认表（`javascript:`, `file:`, `data:`, `mailto:`, `ftp:`, `blob:`, `about:`, `ssh:`, `tel:`, `view-source:`, `ws:`, `wss:`），这样的列表不会关闭 scheme 检查（fail-closed）。比较不区分大小写，比较前按 WHATWG URL 预处理去掉首尾 C0 控制字符与空格（U+0000–U+0020）并删除所有 ASCII tab/LF/CR；表中空串前缀不匹配任何值，只含空串的列表按上述规则回落默认表。注册与更新（PUT）共用同一张表；grant 含 `authorization_code` 时必填（缺失为 `invalid_redirect_uri`） |
| `token_endpoint_auth_method` | 见右 | `none` → `RequireClientSecret=false`，不签发 secret；`client_secret_basic` / `client_secret_post` / 缺省 → 签发 secret，模型字段留空，回显 `client_secret_basic`；`private_key_jwt` / `tls_client_auth` / `self_signed_tls_client_auth` → `TokenEndpointAuthMethod` 取原值，不签发 secret；其他值 `invalid_client_metadata`。**注意**：`none` 与 `grant_types` 中的 `client_credentials` 可同时登记，注册与更新（PUT）同样不做交叉检查，已有 client 一次 PUT 即可改成这一组合；默认装配下这样的公开 client 只凭 `client_id` 即可在 token 端点以 `client_credentials` 取得 access token，而 `client_id` 不是秘密（注册响应会回显，授权请求也会携带）。宿主启用 DCR（尤其是 `OpenRegistration()`）时应开启 [`RequireClientCredentialsAuthentication()`](#收紧选项默认全关)，此类 token 请求得 `invalid_client`；或开启高安全档位，其下 `none` 不是允许的认证方式，注册与 PUT 即被拒绝（400 `invalid_client_metadata`） |
| `grant_types` | `SetAllowedGrantTypes`、`AllowOfflineAccess` | 只接受 `authorization_code`、`client_credentials`、`refresh_token`（后者映射为 `AllowOfflineAccess=true`）；缺省 `["authorization_code"]`；空数组或其他值 `invalid_client_metadata` |
| `response_types` | 不存储 | 只接受 `code`；省略时随 grant 推出；显式提交且与 grant 不一致（RFC 7591 §2.1）→ `invalid_client_metadata`；推出为空集时回显省略该成员 |
| `scope` | `AllowedScopes` | 空格分隔；缺省（含 `null`）取 `DefaultScopes`；每个值须在 `AllowedScopes` 内；给出但为空串或只含空白 → 无 scope 的 client（`AllowedScopes` 为空，响应省略 `scope` 成员），注册与 PUT 相同 |
| `client_name`、`client_uri`、`logo_uri` | `ClientName`、`ClientUri`、`LogoUri` | 字符串；`client_uri`、`logo_uri` 非空时以 `redirect_uris` 的生效前缀表中任一前缀开头（同样的大小写与预处理规则，如 `javascript:`、`DATA:`、`" javascript:x"`、`"java\tscript:x"`）→ 400 `invalid_client_metadata`，描述以成员名开头，不写存储；不论 `RefusePrivateNetworkUris` 与档位，注册与 PUT 相同。不要求绝对 URI 或 https（那是 **外呼地址过滤** 的职责） |
| `jwks`、`jwks_uri` | `Jwks`（紧凑 JSON 文本）、`JwksUri` | `jwks` 须为 JSON 对象，`keys` 至少一把密钥，每把有 `kty`；含私钥成员、对称密钥或重复的成员名时拒绝，描述只写第几把；两者不得同给 |
| `token_endpoint_auth_signing_alg` | `TokenEndpointAuthSigningAlgorithms=[v]` | 字符串 |
| `tls_client_auth_subject_dn`、`tls_client_auth_san_dns`/`_uri`/`_ip`/`_email` | 对应 `TlsClientAuth*` | 字符串。`tls_client_auth_subject_dn` 须是 RFC 4514 主题名，最长 8192 字节，一个 RDN 最多 32 个属性；无法解析或超出上限 → `invalid_client_metadata`；写法见 [mTLS 接入指南](mtls-client-auth-guide.md#匹配规则) |
| `tls_client_certificate_bound_access_tokens` | `TlsClientCertificateBoundAccessTokens` | 布尔，缺省 false |
| `dpop_bound_access_tokens` | `RequireDPoP` | 布尔，缺省 false |
| `require_pushed_authorization_requests` | `RequirePushedAuthorizationRequests` | 布尔，缺省 false |
| `initiate_login_uri` | `InitiateLoginUri` | 字符串 |
| `backchannel_logout_uri`、`backchannel_logout_session_required` | `BackChannelLogoutUri`、`BackChannelLogoutSessionRequired` | 前者非空时与 `client_uri`、`logo_uri` 一样按生效前缀表拒绝（400 `invalid_client_metadata`，任何装配下均生效，不论开关与档位）；非空时须为带主机的绝对 http 或 https 地址，不含 fragment 与用户信息，须百分号编码的字符也与 `redirect_uris` 一样拒绝（非 ASCII 字符暂不拒绝）；`token_endpoint_auth_method` 为 `none` 时须为 https；后者缺省 false（OIDC Back-Channel Logout §2.2），不取 `NewClient()` 的 true |
| `backchannel_authentication_request_signing_alg` | `BackchannelAuthenticationRequestSigningAlgorithm` | 字符串（CIBA Core 1.0 §4），非字符串 → `invalid_client_metadata`（`… is not a string`）；注册与 PUT 相同，PUT 省略即清空；值非空时回显，空时省略。取值由 client 配置校验器检查（DCR 不另写规则）：只在启用非对称 request object（`RequireAsymmetricRequestObjects()` 或高安全档位）时可登记，且须属于服务器接受的集合（档位下只有 PS256、ES256），否则 400 `invalid_client_metadata`，描述为校验器消息；宿主替换配置校验器时该检查随之替换。DCR 不开放 CIBA grant（`grant_types` 仍只收上表三项），该成员只是登记算法 |

其余字段取 `models.NewClient()` 的默认值，`Enabled=true`、`RequireConsent=true`（注册的 client 一律需用户同意，该字段不是协议元数据，不接受、不回显）。默认装配的 `ConsentService`（`services/impl.ConsentService`）经容器的 `storage.UserConsentStore` 记住用户的同意决定：client 的 `AllowRememberConsent`（`NewClient()` 默认 `true`）为真且用户在同意页勾选“记住同意”（`ConsentResponse.RememberConsent`）时，按 subject+client 存下所同意的 scope，`ConsentLifetime`（秒）非空时记录在 `CreationTime`+寿命后过期（恰在过期时刻仍有效，过期记录在下次判定时尽力删除）；未勾选时删除已记住的同意。此后同一用户对该 client 的授权请求只要所请求的 scope 都在记住的集合内，就不进同意页，带 `prompt=none` 时也直接成功；请求超出记住的集合、含 `offline_access` 或参数化 scope、记录缺失或过期时仍进同意页，`prompt=none` 下得 `consent_required`。读取同意存储失败（非 `storage.ErrNotFound`）时授权请求不回调 client，而是以错误 `server_error` 重定向到错误页，存储错误只在服务端以 Warn 级别记录日志，日志中的错误文本为 `read user consent: <存储错误的 Go 类型>`，不含存储错误原文（DW-614）。客户端 PUT 更新不清除已记住的同意，只有 DELETE 经 `ClientGrantRevoker` 级联删除。宿主在库内把该 client 的 `RequireConsent` 改为 `false` 可完全跳过同意页，但下一次 PUT 更新会恢复为 `true`。高安全档位开启时 `AuthorizationCodeLifetime` 取档位上限 60 秒，其余默认值本已满足档位。

**回调地址的主机**：注册与更新（PUT）相同，不合格时答 400 `invalid_redirect_uri`，不写存储。

- `http` 只接受主机 `127.0.0.1`、`[::1]` 和 `localhost`（不区分大小写）。须写成这几种形式：`127.0.0.2`、`localhost.`、`app.localhost` 和 `http://[0:0:0:0:0:0:0:1]/cb` 都被拒绝。
- 高安全档位下 `http` 只接受 `127.0.0.1` 与 `[::1]`，不接受 `localhost`。
- 原生应用应登记 `127.0.0.1` 或 `[::1]`：授权请求可以换用其他端口，条件见「[回调地址](#回调地址redirect_uri)」。`localhost` 的端口须与登记值相同。
- `https` 地址的主机可以是 IP 地址。其他 scheme（如 `com.example.app:/cb`、`myapp://cb`）不检查主机。
- 已经登记的 client 不重新检查，原地址继续可用。下次更新须提交合格的地址，否则更新被拒，原登记不变。

**CORS**：默认不为任何注册的 client 设 CORS origin。宿主设 `Options.PublicClientCors: true` 时，`token_endpoint_auth_method` 为 `none` 的 client 的 `AllowedCorsOrigins` 取其 http/https `redirect_uris` 的 origin（小写 scheme 与主机，省略默认端口，去重保序），经注入 store 的 origin 查询通过 CORS 检查；须同时调用 `EnableCors`，见[浏览器跨源访问](#浏览器跨源访问cors)。该字段不是协议元数据，不接受、不回显。其他认证方式的 client 不设 CORS origin。开关只在注册与更新（PUT）时起作用：宿主改变开关后，已存储 client 的 `AllowedCorsOrigins` 保持原样，直到该 client 下一次 PUT 或宿主在库内改记录。

### 客户端配置的读取、更新与删除（RFC 7592）

客户端配置端点与注册端点同一路由，handler 按方法与 URL 查询参数 `client_id` 分派（`client_id` 只取自 URL 查询，从不读请求体）。

#### 方法分派

| 方法 | 无 `client_id` | 带非空 `client_id` |
|------|------|------|
| POST | 注册（RFC 7591） | 注册（查询参数被忽略，`client_id` 照常新签发） |
| GET | 405，`Allow: POST` | 读取（RFC 7592 §2.1） |
| PUT | 405，`Allow: POST` | 更新（RFC 7592 §2.2） |
| DELETE | 405，`Allow: POST` | 删除（RFC 7592 §2.3） |
| 其他 | 405，`Allow: POST` | 405，`Allow: GET, PUT, DELETE` |

#### RAT 认证

读取、更新与删除都以 registration access token 作 Bearer 令牌（`Authorization: Bearer <RAT>`）。注册时的准入策略（`Options.Admission`）不作用于这三者。

1. 无 `Authorization` 头、不是 Bearer 方案或令牌为空 → 401 `WWW-Authenticate: Bearer`（不带错误码，RFC 6750 §3.1）。
2. 算出出示令牌的摘要后按 `client_id` 调用 `FindClientRegistration`：`storage.ErrNotFound` → 401；其他错误 → 500 固定纯文本体（记日志）。
3. 记录的 `RegistrationAccessTokenDigest` 为空 → 401：这类 client 不可经 RFC 7592 管理。
4. 摘要与记录常数时间比较不等 → 401。

2–4 的 401 形态相同：`WWW-Authenticate: Bearer error="invalid_token"`，不区分 client 不存在、摘要为空与令牌错误（RFC 7592 §2.1/§2.2：client 不存在也回 401）。认证失败不写存储。日志只记 `client_id` 与错误，不写 secret、RAT 及其摘要。

#### 读取

`GET /connect/register?client_id=…`，认证通过后：

- 不用 secret 的 client（`none`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`）：不写存储，直接返回。
- 用 secret 的 client（渲染为 `client_secret_basic` 者，即注册时登记 `client_secret_basic`、`client_secret_post` 或缺省者）：**每次读取轮换 secret**。签发新 secret 替换全部旧 secret（旧 secret 随即在 token 端点失效），带读到的 `Revision` 调用 `UpdateClientRegistration`；`storage.ErrVersionConflict` 时重新 `FindClientRegistration`，对最新记录重做第 3、4 步认证与 secret 类判定（并发更新可能已改认证方式），再签发另一个新 secret 重试。写入总次数上限 5，耗尽或其他存储错误 → 500，响应不含 secret。每个 200 响应返回的 secret 都是该请求自己提交成功的那一个；并发读取时最后提交的那个生效。轮换只替换 secret，其余字段原样写回（不像 PUT 那样重建 client：`RequireConsent`、`AllowedCorsOrigins`、`Enabled` 等宿主在库内的设定保持不变）。
- 写入时 store 返回 `storage.ErrNotFound`（记录在读取与写入之间被删除）→ 401 `invalid_token`，不重试。

#### 更新

`PUT /connect/register?client_id=…`，`Content-Type: application/json`，请求体为该 client 的**全部**元数据。顺序：

1. 非 JSON → 415；随后 RAT 认证（同上）；请求体超过 1 MiB → 413；请求体不是单个 JSON 对象 → 400 `invalid_client_metadata`。
2. 线上检查，均 400 `invalid_client_metadata`：带 `registration_access_token`、`registration_client_uri`、`client_secret_expires_at`、`client_id_issued_at` 任一成员即拒（RFC 7592 §2.2）；`client_id` 缺失、不是字符串或不等于查询参数即拒；给出 `client_secret` 时须为字符串，且等于该 client 现有某个 `SharedSecret` 的原值（没有 `SharedSecret` 的 client 给出即拒）。client 自选的 secret 永不采用。
3. 元数据映射、`software_statement`、默认值与错误码全部同注册（见上文「端点契约」与「元数据映射」）。**省略的成员按缺省重建**（RFC 7592 §2.2"省略视为清空"），例如未带 `client_name` 即清除名称、未带 `scope` 即取 `DefaultScopes`。
4. 保留：`client_id` 取记录值；`Enabled` 取记录中 client 的值（停用的 client 仍可读取与更新，更新不会重新启用它）；secret 按认证方式切换——更新前后都用 secret 时沿用现有 secret，不轮换、不签发；由不用 secret 改为用 secret 时签发新 secret 并在响应中返回；改为不用 secret 时清空 secret。RAT 不变，摘要与注册时间原样写回。
5. 以与注册相同的校验器（及高安全档位冲突检查）校验即将写回的 client，不通过 → 400 `invalid_client_metadata`。
6. 带读到的 `Revision` 调用 `UpdateClientRegistration`。`storage.ErrVersionConflict` 时重新加载记录，从 RAT 认证第 3 步起整段重做（含 `client_secret` 相符检查、保留规则、校验与 secret 签发），与读取共用上限 5；耗尽或其他存储错误 → 500，存储不变。写入时 `storage.ErrNotFound` → 401 `invalid_token`。

**注意**：更新以 `models.NewClient()` 为底重建 client（高安全档位开启时取档位值），只有上表的协议元数据由请求决定。宿主在 wicket 之外对已注册 client 施加的收紧——令牌寿命、Claims 等非元数据字段——会在 client 的下一次 PUT 时被重置为默认值，收窄过的 `AllowedScopes` 也会回到请求值或 `DefaultScopes`，即 client 可凭一次 PUT 撤销这些收紧。另有两个字段同样由 PUT 重建：`RequireConsent` 总是回到 true（宿主在库内为受信 client 关闭的同意会被恢复）；`AllowedCorsOrigins` 按 `PublicClientCors` 重新推导，宿主手工设置的 origin 被覆盖。

#### 删除

`DELETE /connect/register?client_id=…`，RAT 认证（同上）通过后：

1. 若构造 handler 的 `di.ClientRegistrationServices.GrantRevoker` 为 nil（宿主自建 services 而未给撤销器；组合根总会填入）→ 记日志、500，注册不删除。未认证的请求仍先得 401。
2. 带读到的 `Revision` 调用 `RemoveClientRegistration`。`storage.ErrVersionConflict` 时重新加载记录、重做 RAT 认证第 3、4 步后重试，与读取、更新共用上限 5；耗尽或其他存储错误 → 500（记日志），不级联。`storage.ErrNotFound`（记录已被并发删除）→ 401 `invalid_token`，不级联。
3. 删除即立墓碑：存在性闸门从此生效，`client_id`、它的 secret 与 RAT 一并失效；同一 `client_id` 再 `RegisterClient` 得 `storage.ErrDuplicateHandle`，再次 `DELETE` 得 401 `invalid_token`（RFC 7592 §2.3：client 不存在回 401）。停用（`Enabled=false`）的 client 同样可删。
4. 级联撤销该 client 留下的授权，顺序固定：`AuthorizationCodeStore.RemoveAuthorizationCodesByClient` → `RefreshTokenStore.RemoveRefreshTokensByClient` → `ReferenceTokenStore.RemoveReferenceTokensByClient` → `UserConsentStore.RemoveUserConsentsByClient` → `PersistedGrantStore.RemoveAll(ctx, &storage.PersistedGrantFilter{ClientId: clientId})`（过滤器只设 `ClientId`）。每个 store 各调用一次，不论前面是否失败；级联不随请求取消。
5. 全部成功 → `204 No Content`，`Cache-Control: no-store`、`Pragma: no-cache`，无响应体；记一条 Info 日志，含 `client_id` 与四个按 client 删除的条数。
6. 级联有失败 → 500（固定纯文本体，不含细节），**不回滚**注册删除；记一条 Error 日志，含 `client_id`、失败的 store 名与错误类型、各删除条数（未给的 store 计 -1，persisted grant 不计数）。失败那一类记录留在 store 中。授权码、refresh token、reference token 的残留由存在性闸门挡住：授权码与 refresh token 兑换时 client 认证先失败（`invalid_client`），reference token 内省回 `{"active":false}`。用户同意与 persisted grant 不是可兑换的凭证，不受闸门覆盖（persisted grant 仍可能出现在按主体列出的授权中），它们的残留只能由宿主重试 `ClientGrantRevoker.Revoke` 删除。协议面再 `DELETE` 只会得 401，**宿主重试级联的入口是 `services/impl.ClientGrantRevoker`**：以与服务器相同的 store 调用 `services_impl.NewClientGrantRevoker(codes, refresh, reference, consents, persisted, logger).Revoke(ctx, clientId)`。每个按 client 删除都幂等，重试只会重复已完成的删除；空 `clientId` 不调用任何 store。

不级联的残留：设备码（`DeviceFlowStore`）、PAR 请求（`PushedAuthorizationRequestStore`）与 CIBA 请求（`BackchannelAuthenticationRequestStore`）没有按 client 删除，删除后留在 store 中直至过期，由存在性闸门挡住（兑换与消费都重新加载 client）。wicket 内部的 JWT 校验在删除后即拒绝；离线校验 JWT access token 的外部资源服务器接受到过期为止。

#### 成功响应

读取与更新成功时 200，`Content-Type: application/json`、`Cache-Control: no-store`、`Pragma: no-cache`。响应体与注册响应同一组装：由已提交的 client 渲染的元数据，外加 `client_id_issued_at`（注册时刻，不随读取或更新变化）、`registration_access_token`（回显请求出示的 RAT，不轮换）、`registration_client_uri`；仅当本次请求签发了 secret 时再带 `client_secret` 与 `client_secret_expires_at: 0`。

### 未支持

RAT 轮换；`client_secret` 过期（恒为 0）；软件声明；`tos_uri`、`policy_uri`、`contacts`、`software_id`、`software_version` 等其余成员（忽略，不存储、不回显）。未开启外呼地址过滤（见上文「外呼地址过滤」）时，开放注册的 `backchannel_logout_uri` 可指向任意地址。

### 已登记的 client

`jwks`、`backchannel_logout_uri` 与 `redirect_uris` 条数的规则只在注册与更新时检查。以前登记的 client 照常工作，更新时须满足；读取它们会原样返回旧的 `jwks`，其中有私钥或没有密钥时，原样提交更新答 400。

## 检查会话页（OpenID Connect Session Management 1.0）

RP 在 iframe 中打开 `/connect/checksession`，定期向它发送 `client_id + " " + session_state`，得知用户在 OP 的会话是否改变，轮询不产生网络流量。须开启 server-side sessions（`ServerSideSessions.Enabled`）与 `Endpoints.EnableCheckSessionEndpoint`。

| 回答 | 含义 | RP 的做法 |
|---|---|---|
| `unchanged` | 浏览器中的会话与 `session_state` 相符 | 继续轮询 |
| `changed` | 不符，或浏览器中没有会话的状态 | 静默认证（`prompt=none`）一次，采用响应中新的 `session_state` |
| `error` | 状态未知，**不表示已登出**：消息格式不对，或页面在此浏览器、此位置不可用 | 停止轮询 |

RP 从授权响应（成功或错误）取得 `session_state`，其页面的 origin 须与 `redirect_uri` 相同。**响应不带 `session_state` 时，RP 必须停止轮询**，不要继续使用旧值。以下情形不带该参数：

- 请求不是 OpenID 请求，或请求没有会话。会话已丢失而宿主的登录票据仍有效时也是如此（授权成功，没有 `session_state` 与 `sid`），因此登录票据的寿命不宜长于会话寿命。
- `redirect_uri` 没有主机部分（原生应用的自定义 scheme）。
- `redirect_uri` 的主机名含非 ASCII 字符。国际化域名须以 punycode（`xn--` 形式）登记并在请求中使用。

`session_state` 每次都不同，其格式不是公开契约，RP 与宿主都不应解析。自定义 `AuthorizeResponseGenerator` 的宿主应调用 `ValidatedAuthorizeRequest.GenerateSessionStateValue`；自己计算的值会原样返回给 RP，但页面不认。

### 写入的 cookie

| cookie | 默认名称 | 用途 | 寿命 |
|---|---|---|---|
| 状态 cookie | `wicket.session.state` | 检查会话。值由会话标识单向派生，供页面脚本读取，因此不带 HttpOnly | 会话寿命（`ServerSideSessions.SessionLifetime`），不加过期会话保留期 |
| 试探 cookie | 状态 cookie 名加 `.probe.` 与随机串 | 页面加载时确认浏览器能在此保存 cookie。不含用户信息，服务端不读 | 用后即删，最长 60 秒 |

- **名称**：取 `Authentication.CheckSessionCookieName`；与会话 cookie 同名时（默认即如此）加 `.state`。
- **SameSite**：取 `Authentication.CheckSessionCookieSameSiteMode`，Lax 与 Strict 照用，其余按 None。`ServerSideSessions.CookieSecure=false` 时浏览器会拒收 None，改用 Lax。改动这两项不会产生第二个 cookie，下一次写入覆盖旧的；唯一例外见「限制」。
- **Secure** 取 `ServerSideSessions.CookieSecure`，`Path=/`。
- **`Authentication.CheckSessionCookieDomain` 不起作用**（已弃用，设了会在启动时告警），不要依赖它：状态 cookie 从不带 `Domain`，始终仅限 OP 主机。
- **写入与清除**跟随会话 cookie，在同一响应中排在它之后：登录时写入，登出时清除，换人时换成新值，会话丢失时清除。恢复有效会话时，若请求没有带来相符的值，以会话的剩余寿命补写。
- 服务端只用它判断是否需要补写，不用它识别、恢复或沿用会话，也不据此撤销授权。它不是登录凭据，但知道 `sid` 的 RP 能算出它，不得当作秘密或防 CSRF 的值。

### 各种配置下的结果

「正常」指登录后 `unchanged`，登出或换人后 `changed`。

| 配置 | 同站 RP | 跨站 RP | 启动告警 |
|---|---|---|---|
| 默认（Secure、None） | 正常 | 正常；浏览器限制第三方 cookie 时 `error` | 无 |
| `CookieSecure=false`，状态 cookie 为默认的 None（改写为 Lax） | 正常 | `error` | 有，只用于本地开发 |
| 同上，且会话 cookie 也是 None | 会话 cookie 被浏览器拒收，没有会话 | 同左 | 有 |
| `CheckSessionCookieSameSiteMode` 为 Lax 或 Strict | 正常 | `error` | 无 |
| `CheckSessionCookieName` 不合法 | `error` | `error` | 有 |
| `DisableCheckSessionState=true` | `error` | `error` | 无 |

启动告警由 `Freeze()` 记录一次，之后再改选项不会补发。

### 关闭（`ServerSideSessions.DisableCheckSessionState`）

关闭检查会话页，不影响 `sid`、back-channel logout 与 front-channel logout；`EnableCheckSessionEndpoint=false` 会连带停掉 `sid` 与 back-channel logout，不能代替它。适用于：不停机升级的第一步（见 CHANGELOG 的升级说明）；自行实现 `UserSession`、因而不写状态 cookie 的宿主；不想在浏览器中放脚本可读 cookie 的宿主。

关闭后不写状态 cookie，页面仍返回 200，对一切消息回 `error`，discovery 不公布 `check_session_iframe`，授权响应照常带 `session_state`。浏览器中已有的状态 cookie 与当前会话相符时保留到登出或过期，最长一个会话寿命；不符时清除。

### 限制

- **浏览器**：跨站 RP 要求 OP 用 https 且 cookie 为 `SameSite=None; Secure`。浏览器限制第三方 cookie，或 OP、RP 页面不处于安全上下文时回 `error`；本地 http 开发须使用 `localhost` 一类主机名。页面不会请求存储权限。
- **只看浏览器中的状态 cookie**，不查询服务端会话，也不反映宿主登录票据单独失效。宿主在服务端删除会话（`DeleteSession`、`DeleteSessionsBySubjectID`）后，页面继续回 `unchanged`，直到该浏览器下一次带登录票据请求并恢复会话，或状态 cookie 过期。需要及时、可靠通知 RP 的，使用 back-channel logout。
- **反向代理**须原样放行状态 cookie。代理丢弃或改写它时，页面回 `changed` 而补写永远到不了浏览器，RP 会反复静默认证；做不到放行时设 `DisableCheckSessionState=true`。
- **同父域的其他主机**能写入同名 cookie。有多个同名值时，任一相符即为 `unchanged`，页面最多比较前四个有效值；父域下有不可信主机时，它可以使 RP 漏报登出或反复静默认证，但不能取得会话。
- 补写状态 cookie 的响应若晚于另一请求的登出到达浏览器，会留下过时的值。
- 把 `CookieSecure` 从开改为关之后，浏览器可能不让 http 主机覆盖已有的 Secure 同名 cookie，此时须手动清除；Chrome 中的 `localhost` 不受此限。
- **消息长度**上限为 `InputLengthRestrictions.ClientId + 78` 个字符（默认 178），超出回 `error`。
- 页面不公开也不判断哪些来源或 `client_id` 已登记，对任何 http 或 https 来源的消息都会回复；来源参与计算，其他来源使用别人的 `session_state` 只会得到 `changed`。
- 旧的 `results.CheckSessionResult` 不再使用，将在以后的版本移除。

## Discovery 文档结构

`/.well-known/openid-configuration` 返回标准 OIDC 发现文档，包含：
- `issuer` — 发行者标识
- `authorization_endpoint` / `token_endpoint` / `userinfo_endpoint`
- `jwks_uri` — JWKS 端点
- `scopes_supported` / `response_types_supported` / `grant_types_supported`
- `token_endpoint_auth_methods_supported`
- `code_challenge_methods_supported`（S256、plain）

**按装配事实过滤**：`DiscoveryHandler` 在输出前按当前装配实际可服务的能力过滤生成的文档，不只看配置开关：

| 宣告 | 输出条件 |
|------|----------|
| 端点开关所属的键（见下表"开关 → 键"） | 对应 `Endpoints.Enable*` 开关打开。开关关闭时按键撤下，不论值指向本服务路由还是外部绝对 URL；此规则最先执行，其余规则看到的是撤下后的文档。`Endpoints` 为 nil 时跳过 |
| `*_endpoint`、`check_session_iframe`、`jwks_uri`（位于本服务 base URL 下） | 路径已注册为端点路由（scheme 与主机不区分大小写）。指向外部主机的绝对 URL 原样保留；不是绝对 URL 的值（如未展开的 `~/` 相对路径）客户端无法解析，不输出 |
| `check_session_iframe` | `ServerSideSessions` 非 nil、`Enabled=true` 且未设 `DisableCheckSessionState`（另受 `EnableCheckSessionEndpoint` 约束）。不满足时按键撤下，不论值指向本服务路由还是外部绝对 URL，端点仍返回 200。默认装配不开启 server-side sessions，因此默认不宣告 |
| `grant_types_supported` 中的 `device_code` | `device_authorization_endpoint` 仍在文档中 |
| `grant_types_supported` 中的 `urn:openid:params:grant-type:ciba` | `backchannel_authentication_endpoint` 仍在文档中 |
| `backchannel_token_delivery_modes_supported` | 只列 `AllowedDeliveryModes` 中受支持的 `poll` 与 `ping`，保持配置顺序并去重。一个都没有时，按 `EnableBackchannelAuthenticationEndpoint` 关闭处理，撤下它所属的键；端点本身仍在，对请求答 400 `invalid_request` |
| `frontchannel_logout_supported` / `frontchannel_logout_session_supported` | `ServerSideSessions` 非 nil 且 `Enabled=true`（另受 `EnableEndSessionEndpoint` 约束）。默认装配不开启 server-side sessions，因此默认不宣告 |
| `backchannel_logout_supported` / `backchannel_logout_session_supported` | `BackchannelLogoutService` 实现了 `DeliversBackChannelLogout() bool` 且返回 `true`。默认实现在 `ServerSideSessions.Enabled` 与 `Endpoints.EnableCheckSessionEndpoint` 同时为 `true` 时返回 `true`；默认装配不开启 server-side sessions，因此默认不宣告（另受 generator 既有条件 `EnableEndSessionEndpoint` 约束）。见下文"Back-Channel Logout 发送" |
| `authorization_response_iss_parameter_supported` | `EmitIssuerIdentificationResponseParameter` 为 `true` |
| `introspection_signing_alg_values_supported` | 仅由 handler 写入：装配声明了签名内省响应（组合根总是声明），settle 后文档的 `introspection_endpoint` 是本服务 base URL 下的 `connect/introspect` 路由（路径不区分大小写），且 `KeyMaterialService.GetAllSigningCredentials` 至少有一个凭据时，写入全部凭据算法（去重，保持首次出现顺序，与 `id_token_signing_alg_values_supported` 同源）；否则不宣告。宿主同名自定义条目被删除并记录告警。读取凭据失败时 discovery 请求返回错误（中间件既有 5xx） |
| `tls_client_auth` / `self_signed_tls_client_auth` | 逐个判定：该方法在已注册解析器的 `GetAvailableAuthenticationMethods()` 中 |
| `tls_client_certificate_bound_access_tokens`、`mtls_endpoint_aliases` | 至少注册了一种 tls 类客户端认证解析器。alias 条目逐条判定：对应主端点仍被宣告，且路径形态（未配置 `MutualTls.DomainName`）的 alias 路径已注册为端点路由（配置了 `DomainName` 的 domain / sub-domain 形态位于其他主机，只看主端点；sub-domain 形态在 base URL 无主机或主机为 IP 字面量而退回路径形态时与主端点同主机，但仍按配置了 `DomainName` 处理，只看主端点）；删空后整个键移除 |
| `pushed_authorization_request_endpoint` / `require_pushed_authorization_requests` | 仅由 handler 写入：PAR 已启用、其路由已注册且 `EnableAuthorizeEndpoint` 打开时写入端点 URL 与是否全局强制；否则两键一律移除（宿主同名自定义条目同样被移除），PAR 的 mTLS 别名也一并移除。authorize 关闭时推送的请求无处继续，故不宣告 PAR，但 PAR 端点本身照常应答。`mtls_endpoint_aliases` 已宣告且 mTLS 别名路由已注册时追加 PAR 别名（路径形态 `connect/mtls/pushedauthorization`，或按 `MutualTls.DomainName` 的 domain / sub-domain 形态；sub-domain 形态保留 base URL 路径前缀，base URL 无法解析、无主机或主机为 IP 字面量时退回路径形态，与其余别名同一规则，见 `docs/mtls-client-auth-guide.md`） |
| `registration_endpoint` | 动态客户端注册已启用（`clientregistration.Enable`）且其路由已注册时，由 handler 写入 `{base URL}/connect/register`，覆盖宿主同名自定义条目；未启用时不动该键，宿主自定义条目原样保留 |
| `prompt_values_supported` | 仅由 handler 写入：装配声明了账户创建页（`ServerConfig.SetAccountCreationUrl`）且 settle 后文档含 `authorization_endpoint` 时写入 `none`、`login`、`consent`、`select_account`、`create`；否则不宣告。宿主同名自定义条目被删除并记录告警。见「账户创建（`prompt=create`）」 |

开关 → 键（开关关闭时撤下这些键，含宿主经 `Discovery.CustomEntries` 写入的同名值，不论值的形状；唯一例外是 `request_uri_parameter_supported`：`EnableJwtRequestUri` 或 `EnableAuthorizeEndpoint` 关闭时撤下后写入 `false`，见 `EnableJwtRequestUri` 行）：

| 开关 | 撤下的键（或写入的值） |
|------|----------|
| `EnableAuthorizeEndpoint` | `authorization_endpoint`、`request_parameter_supported`、`request_object_signing_alg_values_supported`；`request_uri_parameter_supported` 撤下后写入 `false` |
| `EnableJwtRequestUri` | `request_uri_parameter_supported`：撤下后写入 `false`（不论宿主同名自定义值）。OpenID Connect Discovery 1.0 §3 规定该键省略时默认为 `true`，所以关闭时显式宣告 `false`。`EnableAuthorizeEndpoint` 关闭时同样写入 `false`（无论 `EnableJwtRequestUri` 是否打开，因为没有 authorize 端点可接收 `request_uri`）；仅两开关都打开时宣告生成的 `true`。该键只描述按引用取 request object 的 `request_uri`；PAR 签发的 `urn:ietf:params:oauth:request_uri:` 不受它影响，`false` 时照常可用 |
| `EnableTokenEndpoint` | `token_endpoint` |
| `EnableUserInfoEndpoint` | `userinfo_endpoint` |
| `EnableCheckSessionEndpoint` | `check_session_iframe` |
| `EnableTokenRevocationEndpoint` | `revocation_endpoint` |
| `EnableIntrospectionEndpoint` | `introspection_endpoint` |
| `EnableDeviceAuthorizationEndpoint` | `device_authorization_endpoint`（随之 `grant_types_supported` 去掉 `device_code`） |
| `EnableEndSessionEndpoint` | `end_session_endpoint`、`frontchannel_logout_supported`、`frontchannel_logout_session_supported`、`backchannel_logout_supported`、`backchannel_logout_session_supported` |
| `EnableBackchannelAuthenticationEndpoint` | `backchannel_authentication_endpoint`、`backchannel_token_delivery_modes_supported`、`backchannel_user_code_parameter_supported`（随之 `grant_types_supported` 去掉 `urn:openid:params:grant-type:ciba`） |

任一开关撤下的端点键若在 `mtls_endpoint_aliases` 中有别名（`token_endpoint`、`revocation_endpoint`、`introspection_endpoint`、`device_authorization_endpoint`），该别名随主端点一并去掉，删空后整个键移除。

宣告撤销端点时，文档另含 `revocation_endpoint_auth_methods_supported`，有签名算法清单时还含 `revocation_endpoint_auth_signing_alg_values_supported`，值与 token 端点的对应键相同（两个端点用同一个 client 校验器）；宿主以自定义条目写的同名键被替换，没有可写的值时被去掉；与输出的值不同时记一条 WARN。

值为空数组的顶层键一律不输出（RFC 8414 §3.2），宿主的自定义条目也算。JWKS 不受影响：没有密钥时仍输出 `"keys": []`。

所有协议路由无论开关都会注册，开关关闭的端点返回 404（UserInfo、End Session、Check Session 先检查请求方法，见上文"端点列表"之后关于检查顺序的说明）；因此开关关闭时，上表的键一律不宣告（`request_uri_parameter_supported` 例外，`EnableJwtRequestUri` 或 `EnableAuthorizeEndpoint` 关闭时宣告为 `false`）：既包括指回本服务路由的同名自定义值（`~/` 相对路径或本服务绝对 URL），也包括指向外部主机的绝对 URL，以及依附该端点的能力键的同名自定义值。开关关闭表示本服务不提供该能力，宿主若要宣告外部服务，请用 generator 从不写入的键名。`grant_types_supported` 中的 `device_code` 与 `urn:openid:params:grant-type:ciba` 按上表规则随对应端点键消失，宿主以 `ShowGrantTypes=false` 并在同名自定义条目中写入的列表同样逐项判定，其余值保留。令牌撤销端点与设备授权端点已注册，`revocation_endpoint`、`device_authorization_endpoint` 以及 `grant_types_supported` 中的 `device_code` 在默认装配下照常输出。authorize 或 token 端点关闭后，`response_types_supported`、`response_modes_supported`、`grant_types_supported`（除上述两个值）、`token_endpoint_auth_methods_supported` 等仍照常输出。`frontchannel_logout_supported` / `frontchannel_logout_session_supported` 只在 end-session 端点开启且 server-side sessions 开启时宣告；front-channel 通知地址只按经会话存储核对后的登出上下文生成（见下文"Back-Channel Logout 发送"中的 front-channel 一段）。宿主通过 `Discovery.CustomEntries` 添加的条目不参与过滤，但键名与生成键相同的除外。生成键指 generator 会写入文档的键，其中多数按开关写入：开关打开时 generator 丢弃同名自定义值；开关关闭时 generator 不写该键，同名自定义值会进入生成结果，随即被开关规则撤下。这些键下的值一律按上表过滤（列表值无论是 `[]string` 还是从配置解码出的 `[]any` 都逐项判定）。被过滤撤下的能力，宿主无法借生成键名重新宣告：就端点而言，路径未注册为端点路由时，同名自定义值若指向本服务 base URL 下的该路径（包括宿主在 wicket 端点路由之外自行提供的路径），或不是绝对 URL，照样被撤下，即使自定义值与生成值相同。宿主自有的能力请用 generator 从不写入的键名宣告（例如未启用动态客户端注册时的 `registration_endpoint`），这类键只可能来自宿主，原样保留。

`MutualTls.Enabled=true` 且有任何 mTLS 相关值（上表最后两行）被移除时，记一条 `slog` Warn。

有关发现文档配置的 Warn 与 Error，例如自定义条目被忽略，或键与服务器自己写的相同，同一内容每个 `Root` 只记一次，之后的请求不再重复；内容变化时再记。读取存储失败等运行时故障每次都记。宿主替换了 `responses.DiscoveryResponseGenerator` 时，它自己记的日志不受此限。

### 授权服务器元数据（RFC 8414）

`AuthorizationServerMetadataHandler` 提供 OAuth 2.0 授权服务器元数据文档，供只实现 OAuth 2.0 的 client 发现端点与能力。

- **同源**：文档由装配中同一个 `DiscoveryHandler` 的同一套生成、过滤与 settle 步骤（每个请求各自生成）产出，与 `/.well-known/openid-configuration` 键集合相同、每个键取值相同（包括 OIDC 专属键；RFC 8414 允许附加元数据）。上文按装配事实过滤的规则同样适用。新路由本身不写进任何文档键。
- **路径规则**（RFC 8414 §3）：服务路径 = `/.well-known/oauth-authorization-server` + 文档 `issuer` 的转义路径部分（去掉末尾所有 `/`）。issuer 无路径或只有 `/` 时为裸路径。例：issuer `https://as.example/tenant/one/` → `/.well-known/oauth-authorization-server/tenant/one`。`wicket.AuthorizationServerMetadataPath(issuer)` 按同一规则计算，宿主可直接调用。
- **部署不对称**：issuer 含路径时，AS 元数据位于根下的 `/.well-known/oauth-authorization-server/<issuer 路径>`，而 openid-configuration 仍位于根下的 `/.well-known/openid-configuration`（不在 issuer 路径之下），因此 wicket 前面的代理必须把这两条根路径的 well-known 请求转发给 wicket。
- **匹配**：前缀按端点路由口径不区分大小写；其后的 issuer 路径按转义形式逐字节比较。
- **开关与检查顺序**：沿用 `Endpoints.EnableDiscoveryEndpoint`，无独立开关。先检查方法，再检查开关：GET、HEAD 以外的请求一律 405（开关关闭时也是 405），GET 与 HEAD 请求在开关关闭时 404。
- **404**：GET 请求在开关关闭时、或前缀下的路径与服务路径不符（例如 issuer 含路径时访问裸路径，或 issuer 无路径时访问 `…/oauth-authorization-server/x`、`…/oauth-authorization-server/`）时返回 404（空响应体），不落到宿主的下一个 handler。
- **路由行为变化**：`/.well-known/oauth-authorization-server/` 下任何未被其他路由命中的请求现在都由 wicket 应答（路径不符时 404），不再到达宿主的下一个 handler；宿主在该前缀下自行挂载的路由会被遮盖。
- **CORS**：跟随 discovery 开放，见[浏览器跨源访问](#浏览器跨源访问cors)。

### 缓存 discovery 与 JWKS

discovery、授权服务器元数据与 JWKS 在每次请求时重新生成，默认不带 `Cache-Control`，也没有 `ETag`。依赖方会反复拉取时，可声明缓存秒数，三个端点都带上 `Cache-Control: max-age=<秒数>` 与 `Vary: Origin`：

```go
wicketOptions := godi.GetRequired[*options.WicketOptions](root) // config/options
seconds := 300
wicketOptions.Discovery.ResponseCacheInterval = &seconds
```

- 缓存期内依赖方即使重新拉取，也可能拿到旧的密钥集。计划内更换密钥时，新公钥发布后要等一个 `CacheTTL`、该值与依赖方自己的 JWKS 缓存时间之和，才能用来签名，见「[从宿主凭据切换](#从宿主凭据切换)」。
- 紧急撤下泄露的密钥时没有这段等待：该值加上依赖方自己的缓存时间之内，旧密钥可能仍被信任，新密钥签的令牌也可能验不过，见「[撤下泄露的密钥](#撤下泄露的密钥)」。因此宜取几分钟，不宜取几小时。
- 设为 0 时禁止缓存，三个端点都带 `no-store` 与 `no-cache`。

## 浏览器跨源访问（CORS）

默认关闭：协议端点不返回 CORS 头，预检答 405。浏览器中的单页应用要跨源调用时：

1. 在 `Freeze` 之前调用 `cfg.EnableCors()`。
2. 在 client 的 `AllowedCorsOrigins` 登记页面的来源，写成浏览器发送的形式：小写的 scheme 与主机，非默认端口才写端口，没有路径和末尾斜杠，例如 `https://app.example`、`http://localhost:3000`。不支持通配，`null` 不会获准。
3. 需要时设 `WicketOptions.Cors.PreflightCacheDuration`，减少预检。

默认开放 discovery、AS 元数据、JWKS、token、userinfo、revocation。`WicketOptions.Cors.CorsPaths` 可以再加 `/connect/pushedauthorization`、`/connect/deviceauthorization`、`/connect/register`；写入其他路径时 `Freeze` 失败。授权端点与登出端点由浏览器导航访问，永远不开放（RFC 9700 §2.6）。

来源获准的条件是有一个启用且配置有效的 client 登记了它。响应从不允许携带凭据，脚本不要使用 `credentials: "include"`。允许的请求头为 `Authorization`、`Content-Type`、`DPoP`，可读的响应头另有 `DPoP-Nonce` 与 `WWW-Authenticate`。

`SetClients` 与 `SetClientsProvider` 的列表按 client id 与来源各建一次索引，之后的请求复用。运行时列表有任何变化，都由 `SetClientsProvider` 返回新的切片，其中改动过的 client 用新的对象；不支持就地修改正在使用的切片或 client：client 只能按建索引时的 id 和位置找到，就地放入、移动或改了 id 的 client 一律按未知 client 拒绝，就地交换两个 client 的位置后两个都会被拒绝。内容没有变化时请返回同一个切片，否则每个请求都要重建索引。

CORS 只决定浏览器脚本能否读取响应，不代替客户端认证，也不阻止其他程序访问。

**只在一处处理 CORS。** 宿主的中间件或反向代理已经处理时，不要调用 `EnableCors`，否则响应可能带两个 `Access-Control-Allow-Origin`，浏览器会拒绝。

外层自己处理时，`Access-Control-Expose-Headers` 也由外层负责：须包含 `DPoP-Nonce` 与 `WWW-Authenticate`，否则脚本读不到。

宿主把服务器挂载在 `POST /connect/token` 这类带方法的路由下时，预检到不了 wicket。请用不带方法的路由。

**查询开销。** 每个带 `Origin` 的跨源请求与预检各查询一次 client 存储，预检不需要任何凭据。自己实现 client 存储时：

- 为 `FindClientsByAllowedOrigin` 的来源建索引，否则任何人都能让服务器反复扫描全部 client；
- 开放动态注册并打开 `PublicClientCors` 时，限制注册数量，例如按地址限流并设总数上限，因为登记同一来源的 client 越多，每次查询取回的就越多；
- 清理滥用的注册时删除 client，不要只停用：停用的 client 仍会被查到并逐个排除；
- 对带 `Origin` 的匿名请求限流。

查询失败时该来源不获准，请求本身照常处理。

## 客户端认证方式

| 方式 | 启用 |
|------|------|
| `client_secret_basic` | 默认可用 |
| `client_secret_post` | 默认可用 |
| `private_key_jwt` | `ServerConfig.EnablePrivateKeyJwt`，见[接入指南](./private-key-jwt-guide.md) |
| `tls_client_auth` | `ServerConfig.EnableClientCertificateAuthentication`，并设置 `TrustedAuthorities`，见[接入指南](./mtls-client-auth-guide.md) |
| `self_signed_tls_client_auth` | `ServerConfig.EnableClientCertificateAuthentication` |

共享 secret 按散列保存：`Secret.Value` 是 secret 的 SHA-256 或 SHA-512 摘要的标准 Base64，可用 `utils.Sha256`、`utils.Sha512` 计算，不能填原文。

`client_secret_basic` 的 client id 与 secret 按 RFC 6749 §2.3.1 各自做 form-urlencode（`application/x-www-form-urlencoded`）后再用 `:` 连接、Base64 编码；服务端按同一规则解码，长度上限作用于解码后的值。编码不合法（如裸 `%`）按未提供凭据处理，认证失败；未编码直接发送的 `+` 会被解码为空格。

`Authorization` 头的方案名不区分大小写（RFC 9110 §11.1）：`basic`、`BASIC` 与 `Basic` 同样按 `client_secret_basic` 解析，令牌、CIBA、撤销、设备授权、PAR 与内省端点都适用。

**保存的 secret 逐条校验。** client 与 API 资源的每条 secret 各自判断，第一条通过即认证成功。格式不对的记录不影响其他 secret，仍会记日志，请清理；nil 记录跳过。因此宿主自己的 `validators.SecretValidator` 每次收到至多一条 secret，一次认证可能调用多次，有副作用的要留意；没有任何记录时以空列表调用一次。

**参数只放请求体。** 令牌、内省与 CIBA 端点的参数必须放在请求体。网址里出现这些端点认识的参数时答 400 `invalid_request`，没有值也一样，即使请求体里也有同名参数；`error_description` 写明参数名，不含值。检查在客户端认证之前，所以内省端点未认证的请求遇到这类错误也答 400，不是 401。不认识的查询参数照旧交给自定义校验器；与请求体同名时，请求体的值在前。撤销、PAR 与设备授权端点忽略网址里的参数：把 `scope` 写在设备授权请求的网址里不会缩小范围。

| 端点 | 认识的参数 |
|------|------|
| 三个端点都有 | `client_id`、`client_secret`、`client_assertion`、`client_assertion_type` |
| 令牌 | `grant_type`、`scope`、`resource`、`code`、`redirect_uri`、`code_verifier`、`refresh_token`、`username`、`password`、`device_code`、`auth_req_id` |
| 内省 | `token`、`token_type_hint` |
| CIBA | `scope`、`resource`、`request`、`acr_values`、`binding_message`、`client_notification_token`、`id_token_hint`、`login_hint`、`login_hint_token`、`requested_expiry`、`user_code` |

自定义授权类型自己的参数不在表里；其中若有令牌，也应放在请求体。

**参数不能重复。** 内省、撤销、设备授权与 CIBA 端点认识的参数只能出现一次，`resource` 除外；重复时答 400 `invalid_request`，有空值也算，在客户端认证之前检查。撤销端点认识的参数同内省，设备授权是四个认证参数与 `scope`。CIBA 请求的 `request` 不为空时，认证参数与 `request` 照此检查，其余只检查实际采用的：开启 `RequireAsymmetricRequestObjects()` 或高安全档位时参数取自对象，外层重复不影响；默认不读对象，用的是外层参数，重复仍被拒。令牌端点见「[令牌请求](#令牌请求token-endpoint)」。

## 收紧选项（默认全关）

三项收紧选项可单独开启、任意组合，均默认关闭；关闭时行为与以往完全相同。前两项在 `ServerConfig` 上声明，须在 `Freeze()` 之前调用，之后调用会 panic；重复调用幂等。

```go
cfg := root.ServerConfig()
cfg.RequireAsymmetricRequestObjects()        // request object 只收非对称签名
cfg.RequireClientCredentialsAuthentication() // client_credentials 必须真正认证
cfg.Freeze()
```

| 选项 | 查询方法 | 开启后的行为 |
|------|----------|--------------|
| `RequireAsymmetricRequestObjects()` | `AsymmetricRequestObjectsRequired()` | `request` 与 `request_uri` 两条路径的 request object 只接受 `RS256/384/512`、`PS256/384/512`、`ES256/384/512` 签名。`HS*`、`none`、头部无法解析、JSON 序列化或多签名一律 `invalid_request_object`。验签只使用 client 登记的非对称密钥：对称（`kty=oct`）密钥在验签前被剔除，所以头部写 `RS256`、实际用对称密钥做 HMAC 的请求同样被拒；只登记了对称密钥的 client 无法再使用 request object。discovery 的 `request_object_signing_alg_values_supported` 只宣告上述九个值（宿主同名自定义值同样过滤），过滤后为空则删除该键。CIBA（`/connect/ciba`）的 `request` 参数同样受约束（CIBA Core §7.1.1）：先查长度上限，再以同样的九个算法与剔除对称密钥的规则验签（不要求 `typ`），并要求 `iss`=client_id、`aud`=issuer、`exp`、`iat`、`nbf`、`jti`（非空字符串）齐全；对象有效时认证请求参数只取自对象（只有 `resource` 可以是数组并展开为多值，其他参数以多于一个元素的数组给出时拒绝；数字按十进制、布尔按 `true`/`false`，对象或 `null` 值拒绝），表单中的同名参数一律忽略，`request` 原文不再存储；request object 本身的校验失败都是 `invalid_request`（无描述），对象有效后参数仍走常规校验，可能得到 `invalid_scope` 等其他错误。**`jti` 重放拒绝**：装配期能解析到重放登记来源（已注入 registry，或声明了 `AllowInMemoryReplayRegistryFallback()`）时，对象本身通过全部检查后、内层校验认证请求参数（`scope`、`login_hint`、`binding_message`、`requested_expiry` 等）以及存储请求、发 ping 通知之前，以 `replay.Key(replay.PurposeCIBARequestObject(), client_id, jti)` 登记，记录过期时刻为 max(`exp`, now) + max(`JwtRequestClockSkew`, 0)；同一 client 在记录回收前再次提交同一 `jti`（不论对象其余内容是否相同）→ `invalid_request`（无描述），不存储、不通知；不同 client 的同名 `jti` 互不影响；对象一旦验证通过，其 `jti` 即被消耗，之后请求即使因参数校验被拒或存储失败也不释放，重试须重新签发一个带新 `jti` 的对象；登记端口的其他任何错误 → 固定 500（`text/plain`，正文 `Internal Server Error\n`，`Cache-Control: no-store`），既不判为重放也不放行，日志只记 client_id 与错误类型。无登记来源时不做重放检查（高安全档位下无登记来源则 `Freeze` 失败，见下文）。**`RequireRequestObject`**：client 的 `RequireRequestObject` 为真而 CIBA 请求不带 `request` → `invalid_request`（无描述），不存储；该标志为假时不带 `request` 的 CIBA 请求不受影响。该标志对 CIBA 只在非对称 request object 启用（本选项或高安全档位）时生效；未启用时 CIBA 端点不看该标志，只带表单参数的请求照常受理（该标志对 authorize 端点的强制不受影响）。**client 级签名算法（CIBA Core §4 `backchannel_authentication_request_signing_alg`）**：client 以 `models.Client.BackchannelAuthenticationRequestSigningAlgorithm`（DCR 成员 `backchannel_authentication_request_signing_alg`）登记其签名 CIBA 请求所用的算法；按规格「省略即表示 client 不发送签名请求」，带 `request` 的 CIBA 请求在长度检查之后、验签与 `jti` 登记之前判定：client 未登记该字段 → `invalid_request`（无描述）；头部 `alg` 不是恰为登记值（区分大小写）→ `invalid_request`（无描述）。两者都不消耗 `jti`、不存储、不通知。通过后验签只使用 client 的非对称密钥中不带 `alg` 成员、或 `alg` 恰为登记值的那些（自身声明了别的 `alg` 的密钥会按自身算法验签而不看头部，故剔除）。**与此前的差异**：此前启用本选项后任何持有非对称密钥的 client 都能以九个算法中的任一个发签名请求；现在未登记该字段的 client 的一切签名 CIBA 请求都被拒，迁移方法是为每个发签名 CIBA 请求的 client 设该字段（或经 DCR 登记该成员）。不带 `request` 的请求与该字段无关，行为不变。因此 `RequireRequestObject` 为真而未登记该字段的 client 发不出任何 CIBA 请求：不带 `request` 的请求被 `RequireRequestObject` 拒绝，带 `request` 的请求因未登记算法被拒绝。**配置校验**：默认 client 配置校验器要求该字段为空，或属于服务器接受的 CIBA 签名请求算法集合 `ServerConfig.BackchannelAuthenticationRequestSigningAlgorithms()`（未启用本选项且未开档位为 nil，档位下为 PS256、ES256，否则为上述九个；与 discovery 宣告 `backchannel_authentication_request_signing_alg_values_supported` 用的是同一组算法函数），否则报 `client declares a backchannel authentication request signing algorithm but signed backchannel authentication requests are not enabled`（集合为空）或 `client declares a backchannel authentication request signing algorithm the server does not accept`（值不在集合内，如 `HS256`、`none`，或档位下的 `RS256`）。运行时每次读取 client 都跑该校验器（`storage/impl.ValidatingClientStore`），所以登记了该字段的 client 在本选项与档位都未开启时，或开启档位而登记了档位外算法时，整体为无效配置：所有端点读取它都得 `ErrInvalidClientConfiguration`（同 `private_key_jwt` 未启用时登记该方法的 client）。集合不看 CIBA 端点开关：端点关闭时字段可登记但没有效果。CIBA 端点启用时 discovery 宣告 `backchannel_authentication_request_signing_alg_values_supported` 为上述九个值（覆盖宿主同名值；高安全档位下收窄为 PS256、ES256，见「高安全档位」），端点关闭时删除该键；未开启时该键与 CIBA 行为保持不变（不做重放检查，`RequireRequestObject` 对 CIBA 不生效） |
| `RequireClientCredentialsAuthentication()` | `ClientCredentialsAuthenticationRequired()` | token 端点上 `grant_type=client_credentials`（请求体）的请求，只签发给真正认证的 client：`RequireClientSecret=true` 且 secret 正确（implicit-only client 除外）、`private_key_jwt` 断言认证成功，或 tls 类方法以证书认证成功。公开 client（`RequireClientSecret=false`）只带 `client_id` 或带任意 secret 都返回 `invalid_client`（RFC 6749 §4.4）：凭据在请求体时为 HTTP 400；经 `Authorization` 头（如 Basic `client_id:任意值`）时为 HTTP 401 并带 `WWW-Authenticate`，规则同「令牌请求」节的客户端认证失败。其他 grant 与其他端点（撤销、CIBA、设备授权）不受影响。启用动态客户端注册时尤应开启：注册与更新（PUT）都允许 `token_endpoint_auth_method=none` 与 `client_credentials` 同时登记，见「动态客户端注册」的[元数据映射](#元数据映射) |

强制满足所请求的 acr 同样在 `ServerConfig` 上开启（`RequireRequestedAcr()`），见「强制满足所请求的 acr（`unmet_authentication_requirements`）」。

强制 PAR 不在上表：它随 PAR 特性启用，经 `pushedauth.Options.RequireForAllClients`（全局）或 client 元数据 `RequirePushedAuthorizationRequests`（按 client）开启，见「推送授权请求（PAR）」。

第三项是 client 元数据：`ClientAuthenticationMetadata.TokenEndpointAuthSigningAlgorithms` 为 `private_key_jwt` client 限定断言签名算法，见 [private_key_jwt 接入指南](private-key-jwt-guide.md#按-client-的签名算法白名单)。

## 高安全档位（FAPI 2.0 Security Profile，默认关闭）

`ServerConfig.EnableHighSecurityProfile()` 一个开关把服务端置于面向 FAPI 2.0 Security Profile 的约束组合；查询 `HighSecurityProfileEnabled()`。须在 `Freeze()` 之前调用，之后调用会 panic；重复调用幂等。未开启时任何行为与 discovery 文档都不变。单项收紧仍可独立开启，档位不会关闭任何单项。档位既不禁止也不关闭过渡开关 `AllowUnscopedTokenClaims()`（见「[令牌里的用户声明](#令牌里的用户声明)」），`Freeze` 仍为它记 WARN。

```go
cfg := root.ServerConfig()
cfg.EnableHighSecurityProfile()
cfg.EnablePushedAuthorizationRequests(pushedauth.Options{}) // 前置：PAR
cfg.EnableDPoP(dpop.Options{})                             // 前置：发送方约束（DPoP 或 mTLS）
cfg.EnablePrivateKeyJwt(clientassertion.Options{})          // 前置：非对称客户端认证（private_key_jwt 或 mTLS）
godi.GetRequired[*options.WicketOptions](root).IssuerUri = "https://as.example.com" // 前置：固定 issuer
cfg.Freeze()
```

档位不改写宿主在 `ServerConfig` 上声明的特性选项：这些收紧以「单项声明 ∨ 档位」计入 getter 返回的生效值，开关调用顺序不影响结果。例外是 `WicketOptions` 的四个字段：`Freeze` 把 `UseSeeOtherRedirects` 与 `EmitIssuerIdentificationResponseParameter` 置为 true，覆盖宿主显式设置的 false；并在 `UserInteraction.ConsentAnswerLifetime` ≤0 时将其置为 5 分钟，宿主设的正值保留；`JwtRequestClockSkew` 被限制在 10 到 60 秒，改动非零值时记 WARN。需要宿主注入缝的特性（PAR、DPoP、`private_key_jwt`、mTLS）档位不代开，也不静默降级。

**装配期前置（`Freeze` 一次汇总全部缺项后 panic，消息以 `high security profile cannot be served: ` 开头）**

| 前置 | 说明 |
|------|------|
| PAR 已启用 | `EnablePushedAuthorizationRequests` |
| 发送方约束 | DPoP 或 mTLS 客户端证书认证至少启用一项 |
| 非对称客户端认证 | `private_key_jwt` 或 mTLS 客户端证书认证至少启用一项 |
| 固定 issuer | 启用 `private_key_jwt` 时须设 `WicketOptions.IssuerUri` 或 `clientassertion.Options.Issuers`（未开启档位时同样要求）。此项不在上述汇总消息内：汇总检查通过之后单独 panic，消息以 `private_key_jwt` 开头 |
| `request_uri` 寿命 | PAR 的 `RequestUriLifetime`（取默认值后）< 600 秒 |
| 算法集非空 | DPoP、`private_key_jwt` 启用时，配置算法与 {PS256, ES256} 的交集非空 |
| 静态 client 不冲突 | `SetClients` / `SetClientsProvider` 列表中与档位冲突的 client 逐个列出 client_id 与冲突项 |
| 服务端签名凭据算法 | 只允许 PS256、ES256（单一来源 `validators/impl.HighSecurityProfileSigningAlgorithms()`）。来源与签发时一致、二选一：启用自动密钥管理时，检查 `Freeze` 确定的那份配置（签发用的也是它，见[自动签名密钥管理](#自动签名密钥管理默认关闭)）的 `AllowedAlgorithms`，集外的每个算法一条缺项（默认 `[RS256]` 即失败；`keymgmt` 不能生成 PS* 密钥，实际须设 `AllowedAlgorithms=[ES256]`、`DefaultAlgorithm=ES256`；收紧后管理器立即新建允许算法的密钥，`AutoCreate` 关闭时除外；密钥库中已有的 RS256 密钥不再用于签名，公钥继续发布到自然到期），同时配置了宿主签名 store 时 `Freeze` 失败；否则检查 `Freeze` 从宿主签名 store 读到的凭据（见[签名算法的选择](#签名算法的选择)），凭据算法不在集内一条缺项（点名 store 序号与算法），store 返回错误一条缺项（只点名 store 序号，不含错误原文与密钥材料）。nil 凭据跳过；没有任何签名凭据不算缺项。运行中每次取凭据也按同一规则检查，见下文「运行中的签名算法」 |
| 重放登记来源 | 注入重放登记（`SetReplayRegistry` / `SetReplayRegistryProvider`）或声明 `AllowInMemoryReplayRegistryFallback()`，供 CIBA request object 的 `jti` 重放拒绝使用。此项不在上述汇总消息内：由重放登记注入缝检查报出，panic 消息点名特性 `ciba_request_object` 并提示注入 registry 或调用 `AllowInMemoryReplayRegistryFallback` |

**生效值**

| 约束 | 生效方式 |
|------|----------|
| PAR 对所有 client 必需 | `PushedAuthorizationRequestsOptions().RequireForAllClients` 为 true；未经 PAR 的授权请求按既有路径拒绝。因此从不按 `request_uri` 抓取 request object |
| PAR 必须带 `redirect_uri` | 由既有的授权请求校验满足（行为不变）：任何 PAR 或授权请求缺 `redirect_uri` 都返回 HTTP 400 `invalid_request`，档位不另加检查 |
| request object 只收 PS256、ES256 | `AsymmetricRequestObjectsRequired()` 为 true，规则同「收紧选项」，但生效算法集收窄为 {PS256, ES256}（authorize 的 `request` / `request_uri`、PAR、CIBA 共用同一装饰器）：头部 `alg` 为其他算法（含 RS*、PS384/512、ES384/512）→ `invalid_request_object`（CIBA 为 `invalid_request`）；验签前除剔除对称密钥外，还剔除自身声明了 `alg` 且不在集内的 client 密钥（这类密钥按自身 `alg` 验签而不看头部，例如头部写 PS256、密钥声明 `alg: RS256` 时会以 RS256 验签）。只开 `RequireAsymmetricRequestObjects()` 而未开档位时仍为九个算法。client 的 `BackchannelAuthenticationRequestSigningAlgorithm` 在档位下只能取 PS256 或 ES256，其他值（如 `RS256`）使该 client 成为无效配置 |
| `client_credentials` 必须认证 | `ClientCredentialsAuthenticationRequired()` 为 true，同「收紧选项」 |
| 浏览器重定向 303 | `Freeze` 把 `WicketOptions.UseSeeOtherRedirects` 置真 |
| 授权响应带 `iss` | `Freeze` 把 `WicketOptions.EmitIssuerIdentificationResponseParameter` 置真 |
| 签名算法 | `PrivateKeyJwtOptions()`、`DPoPOptions()` 的 `SigningAlgorithms` = 配置值 ∩ {PS256, ES256}（保持配置顺序）；client 的 `TokenEndpointAuthSigningAlgorithms` 照旧须落在生效集内 |
| 时钟偏差 10 到 60 秒 | 客户端断言（`clientassertion.Options.ClockSkew`）、DPoP proof（`dpop.Options.ClockSkew`）、授权请求与 CIBA 的 request object（`WicketOptions.JwtRequestClockSkew`）。范围内的配置值原样使用，范围外取最近的边界，不报错；`JwtRequestClockSkew` 未配置时为 10 秒，另两项未配置时为默认的 60 秒。宿主配置的非零值被改动时，`Freeze` 为每个字段记一条 WARN `the high security profile changed a clock skew`，带 `option`、`configured`、`effective`。断言与 DPoP 原本就不合法的值（负数、超过 10 分钟）仍使 `Freeze` 失败。`JwtRequestClockSkew` 在 `Freeze` 之后不要再改：`Freeze` 只检查一次，之后写入的值不受这一范围限制，也不告警 |
| 客户端断言的 `aud` | `PrivateKeyJwtOptions().RequireStringAudience` 为 true：只接受等于 issuer 的字符串，数组一律拒绝 |
| 外呼地址过滤（仅 DCR 已启用时） | `ClientRegistrationOutboundFilteringEnabled()` 为 true：注册与更新拒绝 http 或字面非公网地址的 `jwks_uri`、`backchannel_logout_uri`、`client_uri`、`logo_uri`，自建外呼 client 拒绝非公网地址，同 `clientregistration.Options.RefusePrivateNetworkUris`（见「动态客户端注册」**外呼地址过滤**）。未启用 DCR 时档位不改变外呼行为 |
| 数据保护（AEAD） | `DataProtectionEnabled()` 为 true：容器的 `dp.DataProtectionProvider` 绑定自 `Freeze` 起改用 AEAD，见「数据保护（AEAD，默认关闭）」 |
| 登出时撤销在线 refresh token | `RevokeOnlineRefreshTokensOnLogout()` 为 true，见「登出时撤销在线 refresh token」；不新增 `Freeze` 前置 |
| consent 答案有效期 | 宿主未设正值时 `Freeze` 把 `WicketOptions.UserInteraction.ConsentAnswerLifetime` 置为 5 分钟；宿主设的正值保留。见「授权与同意（consent 答案）」 |

`WicketOptions` 在构建根容器时就已物化，早于宿主调用开关；因此档位只在物化时登记该值，303 与 `iss` 两项在 `Freeze` 时置真，consent 答案有效期与 `JwtRequestClockSkew` 也在 `Freeze` 时写入。

档位对资源端 JWT Bearer handler（`auth/jwt`）只有一项作用：容器物化的 `jwt.Options`（经 `OptionsMonitor[*jwt.Options]` 取得，容器默认构造的 handler 用它）的 `IncludeBearerChallenge` 被置为 true，质询 401 带 RFC 6750 `WWW-Authenticate: Bearer` 头（认证失败时带 `error="invalid_token"`，见 [外部提供者指南 · Bearer 质询](./external-providers-guide.md#bearer-质询includebearerchallenge)）；宿主手工构造、不经容器取选项（使用自有选项）的 handler 不受影响，档位也不代开其他开关。资源服务器应自行收紧：建议开启 `TokenValidationParameters.RequireExpirationTime`（拒绝无 `exp` 的 token）；使用 DPoP 校验时设置 `DPoPValidationConfig.RequireDPoP`（只接受 DPoP 方案），不启用 DPoP 校验时设置 `jwt.Options.RejectDPoPBoundBearerTokens`（拒绝以 Bearer 出示的 DPoP 绑定 token），见 [资源端 JWT Bearer handler](#资源端-jwt-bearer-handler)。

档位的「浏览器重定向 303」只覆盖协议端点，不覆盖 auth 包的外部登录重定向（回调成功、`access_denied`、外部登录失败、默认质询跳转），档位也不会代开该项；启用档位的宿主建议同时调用 `SetExternalLoginSeeOtherRedirects(true)`，详见 [外部提供者指南 · 外部登录重定向使用 303 See Other](./external-providers-guide.md#外部登录重定向使用-303-see-other)。

**运行中的签名算法**

`Freeze` 之后，档位每次取签名凭据时都检查算法。宿主 store 换入 PS256、ES256 以外的凭据后，该凭据不用于签名（ID Token、JWT access token、登出令牌、JWT 内省响应），也不进入 discovery：

- 还有合规凭据时改用它（按 store 次序取第一个），照常签发。
- 没有合规凭据时，需要签名的请求答 500，正文固定、不含原因；登出照常完成，但该 client 收不到登出令牌，记 WARN；discovery 省略两个签名算法键。不需要签名的请求不受影响，例如不含 `openid` 且使用 reference token。用掉的授权码和 `auth_req_id` 不恢复，client 须重新发起；refresh token 不会被消耗，凭据恢复后可继续使用。
- 首次略过某种算法时记一条 WARN：`signing credential withheld: its algorithm is not permitted`，属性为 `algorithm` 与 `permitted`。同一服务端实例对每种算法只记一次，之后再出错也不再记；请求因此失败时，每次另有一条 ERROR。

宿主应确认所有轮换来源只产出 PS256 或 ES256，轮换时先发布新公钥、再换签名凭据，并监控上述日志。

client 的 `AllowedIdentityTokenSigningAlgorithms` 或 API 资源的 `AllowedAccessTokenSigningAlgorithms` 如果只含集外算法（如只有 `RS256`），相应的 ID Token 或 JWT access token 请求答 500，换凭据不能恢复；登出令牌同 ID Token，也不投递；reference token 不受影响。`Freeze` 对静态登记的 client 与资源各记一条 WARN，不阻止启动。应在列表中加入 `PS256` 或 `ES256`，或清空列表。v0.20.0 至 v0.22.0 的本文写过 API 资源的列表无须处理，这一点已不适用。

验签与 JWKS 不按档位收窄：开启档位之前以其他算法签发的令牌，在其公钥撤下之前仍能通过验证。FAPI 2.0 Security Profile §5.4.1 的算法要求也覆盖处理 JWT 的一方，这一点目前没有做到；不需要旧令牌时，应从验证公钥中撤下集外算法的公钥。

**client 冲突**（`validators/impl.HighSecurityProfileConflicts` 判定，`ClientConfigurationValidator` 在其他检查之后报 `client conflicts with the high security profile: ...`）：

- `TokenEndpointAuthMethod` 不是 `private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`（包括只配共享 secret 的 client 与公开 client）；
- `RequireDPoP` 与 `TlsClientCertificateBoundAccessTokens` 都未开启；
- `RequirePkce` 为 false，或 `AllowPlainTextPkce` 为 true；
- 允许的 grant 含 `password`、`implicit` 或 `hybrid`；
- `AuthorizationCodeLifetime` > 60；
- `RequestUriLifetime` ≥ 600；
- `RedirectUris` 含 `http` 方案，且主机不是 `127.0.0.1` 或 `[::1]` 这两个 IP 字面量（`localhost` 也算冲突）。

注意 `storage/models.NewClient()` 的默认 `AuthorizationCodeLifetime` 是 300，开启档位后用默认值构建的 client 都会冲突。最小合规 client：`TokenEndpointAuthMethod` 为 `private_key_jwt`（或一种 tls 方法）、`RequireDPoP`（或 `TlsClientCertificateBoundAccessTokens`）为 true、`AuthorizationCodeLifetime` ≤ 60、允许的 grant 不含 `password`、`implicit`、`hybrid`、`RedirectUris` 用 `https`；`RequirePkce` 与 `AllowPlainTextPkce` 保持默认（true / false）。

冲突处理时机：静态列表在装配期已知，`Freeze` 直接失败，同时报出 `TokenEndpointAuthSigningAlgorithms` 落在收窄后算法集之外的静态 client（`validators/impl.HighSecurityProfileSigningAlgorithmConflict`，沿用默认 `ClientConfigurationValidator` 的整条算法规则，因此不用 `private_key_jwt` 却列出了算法的 client 也一并报出，不论算法是否在集内；宿主替换 `ClientConfigurationValidator` 不改变这项装配期检查）；注入的 client store 在装配期无法枚举，沿用 `ValidatingClientStore` 的既有语义，在请求期按无效 client 处理（token 端点与 PAR 端点返回 `invalid_client`，并记日志）。宿主若替换 `ClientConfigurationValidator`，请求期的冲突检查随之失效，由宿主自行负责。

**discovery**（openid-configuration 与 RFC 8414 元数据是同一文档）只删减、不新增未实现的宣告：`require_pushed_authorization_requests` 为 `true`；`code_challenge_methods_supported` 只留 `S256`；`token_endpoint_auth_methods_supported` 只留已启用的非对称方法，撤销端点的两个对应键随之收窄；`response_types_supported` 只留 `code`；`grant_types_supported` 去掉 `password`、`implicit`；`authorization_response_iss_parameter_supported` 为 `true`；`token_endpoint_auth_signing_alg_values_supported`、`dpop_signing_alg_values_supported` 与生效算法集一致；`id_token_signing_alg_values_supported`、`request_object_signing_alg_values_supported`、`backchannel_authentication_request_signing_alg_values_supported`、`introspection_signing_alg_values_supported` 四个签名算法键只留 PS256、ES256（含宿主同名自定义值），过滤后为空则删除该键。

**客户端断言的 `aud`**：档位下 `aud` 只接受等于 issuer 的字符串，数组一律拒绝，包括只含 issuer 的数组（FAPI 2.0 Security Profile §5.3.2.1）。日志原因为 `audience_array`，见 [private_key_jwt 接入指南](private-key-jwt-guide.md#aud-规则与迁移提示)。

**不纳入档位**

| 项 | 理由 |
|----|------|
| DPoP 服务端 nonce | FAPI 2.0 为可选（may），宿主可经 `dpop.Options.RequireNonce` 单独开启 |
| `RequireRequestedAcr()` | FAPI 2.0 未要求 |
| refresh token 轮换的消费处置（`SetRefreshTokenConsumption`） | FAPI 2.0 要求除特殊情况外不使用 refresh token 轮换（shall not … except in extraordinary circumstances）；档位不开启它，也不拒绝宿主单独开启，开启档位时宿主不应同时开启轮换 |
| 按会话撤销授权（`SetRevokeGrantsOnSessionSubjectChange`） | 非 FAPI 2.0 要求 |
| TLS、HSTS | 属宿主网络层 |
| 授权端点不支持 CORS | 不需要开关：wicket 从不为授权端点返回 CORS 头，宿主的外层也不得添加 |
| EdDSA | FAPI 2.0 SP §5.4.1 要求在 PS256、ES256、EdDSA（Ed25519）中取用，只用前两者即为合规子集；`keymgmt` 不能生成 Ed25519 密钥，`wicket.SupportedSigningAlgorithms` 与 `clientassertion` 都不含 EdDSA，纳入只会宣告无法端到端服务的算法 |
| client 的 `AllowedIdentityTokenSigningAlgorithms` | 只记 WARN：列出 RS256 等集外算法的 client 在签发 ID token 时找不到匹配凭据而失败（安全侧失败） |
| API 资源的 `AllowedAccessTokenSigningAlgorithms` | 只记 WARN：列出 RS256 等集外算法的资源在签发 JWT access token 时找不到匹配凭据而失败（安全侧失败）；只影响 JWT access token，reference token 不受影响 |

## 数据保护（AEAD，默认关闭）

容器的 `dp.DataProtectionProvider` 绑定（`root.DataProtectionProvider()`，消息句柄、消息 cookie、外部登录 state、keymgmt 私钥记录等都经它保护）默认只做 base64url 编码：保护后的数据可读、可伪造。例如持有某个 sid 的一方可以自己拼出 end-session 回调的登出上下文句柄（`endSessionId`，`Created` 也可随意填写），对该会话的全部 RP 强制背通道登出。开启数据保护后，该绑定改用带完整性保护的 AEAD。

未开启时，登出页总会要求确认（见[宿主登出页](#宿主登出页)），`Freeze` 记一条 WARN。错误页内容（`errorId`）与登出通知句柄仍可伪造，应开启数据保护。

```go
// 密钥一次生成后安全保存、各实例共用，例如：key := make([]byte, 32); rand.Read(key) // crypto/rand
cfg := root.ServerConfig()
cfg.EnableDataProtection()
cfg.SetDataProtectionKey(key) // 至少 32 字节的随机字节（不能用口令）；多实例共享同一密钥
cfg.Freeze()
```

| 方法 | 说明 |
|------|------|
| `EnableDataProtection()` | 声明开启；须在 `Freeze()` 之前调用，之后调用会 panic；重复调用幂等 |
| `SetDataProtectionKey([]byte)` | 设置密钥；密钥须是密码学安全随机数生成器产生的随机字节（如用 `crypto/rand` 生成，不能用口令），长度 < `services/impl.DataProtectionKeyMinLength`（32）时 panic，`Freeze()` 之后调用 panic；密钥被拷贝。设了密钥而数据保护未开启（开关与档位都没开）时 `Freeze()` panic，避免宿主误以为已受保护 |
| `DataProtectionEnabled()` | 生效值 = `EnableDataProtection()` 声明 ∨ `HighSecurityProfileEnabled()`；nil 安全 |

- **档位强制**：开启高安全档位即开启数据保护；档位开启而未设密钥时不算 `Freeze` 缺项，按随机密钥处理。已在使用档位的宿主升级后即改用 AEAD，应调用 `SetDataProtectionKey` 并让所有实例共享该密钥，否则每次重启都会让此前保护的数据失效。首次开启（含升级后被档位强制开启）本身就等同一次换钥：即使设了共享密钥，开启前以 base64 写下的数据也都解不开（后果见下文「多实例与轮换」），滚动升级期间已开启与未开启的实例也读不了彼此写的数据。
- **算法**：子密钥 = HKDF-SHA256（宿主密钥，salt 为空，info = `wicket.dataprotection.v1` 后接 purpose 链，每段带 4 字节大端长度前缀），AES-256-GCM 加密，AAD 同 info；载荷为 `0x01 ‖ nonce(12) ‖ 密文+标签`，外层 base64url（无填充）。purpose 链无歧义：`Create("a.b")`、`Create("a").Create("b")`、`Create("b")` 的子密钥互不相同，彼此解不开。每次保护使用随机 nonce，同一明文的输出各不相同。
- **拒绝而不回退**：`Unprotect` 对篡改、截断、未知版本、他钥或他 purpose 的输出、明文 base64 伪造一律返回 error，绝不回退到 base64 解码。end-session 回调读不出句柄即答 400，不向任何 RP 投递背通道登出。
- **随机密钥**：开启而未设密钥时，`Freeze` 从 `crypto/rand` 生成仅本进程持有的随机密钥，并经 `SetLogger` 的 logger（未设时为 `server.DefaultLogger()`，与 `Freeze` 的 store seam 告警同一回退）输出一条 WARN。这条 WARN 与 store seam 告警都只在 `Freeze` 执行时发出，须在 `Freeze` 之前调用 `SetLogger` 才能由宿主的 logger 收到；之后仍可调用 `SetLogger`，但不会补发此前已发出的告警。
- **多实例与轮换**：服务同一批 client 的多个实例必须共享同一密钥，否则一个实例写出的句柄在另一个实例上解不开。重启（随机密钥）或换钥之后，此前保护的数据全部无法解开：消息句柄与消息 cookie 失效、经它保护的 PAR 载荷与会话 cookie 失效、外部登录（Google/Facebook OAuth）的 state 失效（进行中的外部登录失败）；keymgmt 私钥记录解不开时保持原有阶段，公钥照常发布：`AutoCreate` 开启时本实例另建自己的密钥，不 panic，未到期的记录多了以后逐步放慢，直到原因消除（规则见 [存储持久化接入指南 · 签名密钥存储](./storage-persistence-guide.md#签名密钥存储)）；`AutoCreate` 关闭时没有可用签名密钥，令牌签名失败，直到宿主另行提供密钥。启用自动密钥管理并注入了密钥存储、而数据保护用的是随机密钥时，`Freeze` 失败。
- **生效时机**：绑定在 `NewRoot()` 内就已构造，早于宿主配置，因此它在每次 `Protect`/`Unprotect` 时读取当前生效的提供者；`Freeze` 之前（即使已声明开启）以及未开启时，行为与以往逐字节相同（base64url 编码）。密钥在 `Freeze` 内一次性确定，之后不变。启用自动密钥管理时，`Freeze` 随后用随机数据检查私钥实际使用的提供者能否还原、是否只编码，见[自动签名密钥管理](#自动签名密钥管理默认关闭)。
- **座位**：未开启数据保护时，把 `root.DataProtectionProvider()` 注入 PAR（`SetPushedAuthorizationDataProtectionProvider`）或会话 cookie（`SetSessionCookieDataProtectionProvider`）座位，与注入默认 base64 提供者一样被 `Freeze` 拒绝；开启后可以注入。宿主也可以直接注入 `services/impl.NewAEADDataProtectionProvider(key)`。
- 不改 `services/impl.NewDataProtectionProvider()`（仍只编码），也不改 keymgmt 记录格式标签。

## 签名算法的选择

| 令牌 | 允许的算法 |
|------|-----------|
| ID Token、登出令牌 | client 的 `AllowedIdentityTokenSigningAlgorithms` |
| JWT access token | 受众中各 API 资源的 `AllowedAccessTokenSigningAlgorithms`，取非空列表的交集 |
| reference token | 不签名，不检查 |
| JWT 内省响应、登录页回执 | 不限定，用默认凭据 |

client 的列表不影响 access token，API 资源的列表不影响 ID Token。空列表或只含空串的列表表示不限制。列表内的次序没有意义。自动密钥管理的 `AllowedAlgorithms` 与高安全档位在此之上继续限制，然后在剩下的凭据里取第一个。

**默认凭据**是没有列表限制时所用的凭据：

- 宿主凭据：`SetSigningCredentialStores` 中第一个能用的凭据，与 `kid` 无关。在末尾追加凭据不会改变没有列表的 client 与资源所用的算法。
- 自动密钥管理：依次比较 `Priority`、是否为 `DefaultAlgorithm`、`NotBefore`、`CreatedAt`，见[运行中的行为](#运行中的行为)。

轮换宿主凭据的步骤：

1. 经 `SetValidationKeysStores` 发布新公钥，部署到全部实例。
2. 等依赖方与资源服务器都取得新公钥，时间按它们的 JWKS 缓存计。
3. 把新凭据的 store 移到最前。全部实例的次序须一致。
4. 旧凭据签发的令牌全部过期后，再撤下旧公钥。

更换**不合格**的凭据时，不能把旧凭据留在后面的 store，否则启动失败。先发布新公钥，等 client 取到；再放入新凭据并移走旧凭据，旧公钥留在验证公钥 store；等旧令牌过期后移走旧公钥，然后升级。

v0.23.0 及更早版本默认使用 `kid` 最小的凭据。`Freeze` 发现第一个 store 的凭据不是它时记一条 WARN，写出两把凭据的 `kid` 与算法；这条提醒在下一个大版本移除。凭据有多种算法时另记一条 INFO，写出默认算法。

- **没有匹配的凭据**：不会改用列表之外的算法。令牌端点答 500，正文固定；授权端点不签发令牌，显示错误页。日志写出所要求的算法，ID Token 另写 client。refresh token 不消耗，补上凭据后可继续使用。
- **密钥须与算法相符**：RSA 至少 2048 位；ES256、ES384、ES512 分别用 P-256、P-384、P-521；EdDSA 用 Ed25519；HMAC 密钥不短于散列长度；签名凭据须能签名，不能只有公钥。`Freeze` 同时读取全部签名凭据 store，不相符即失败，并写明是第几个 store（从 0 计）；列表中的 nil 同样使它失败。每个 store 最多等 5 秒，读取失败或超时只记 WARN；高安全档位最多等 30 秒，读不到即启动失败。启用自动密钥管理时不检查宿主的签名凭据。
- **运行中换入不相符的凭据**：它不会被使用，改由后面第一把合格的凭据签名。默认算法可能因此改变，那把凭据的公钥也要事先发布，否则 client 验证不了。一把合格的都没有时，签发令牌答 500。
- **不相符的验证公钥**不发布，也不用于校验，其余公钥不受影响。公钥可以是 Go 的原始公钥或 `jwk.Key`；证书与 PEM 须先解析成公钥。
- 以上每把密钥记一条带 `kid` 的 WARN。进程内同一 `kid` 与原因只记一次，恢复后再次出现也不再记；满 100 条后只再记一条总说明，此后不再逐把记录。
- 用 KMS 或 HSM 时，`crypto.Signer` 的 `Public()` 每次签名前都会调用，应返回缓存的公钥，不要访问网络，类型须为 `*rsa.PublicKey`、`*ecdsa.PublicKey` 或 `ed25519.PublicKey`。
- **启动时的提醒**：`Freeze` 对现有凭据都满足不了的静态 client 与 API 资源各记一条 WARN，写出所要求的算法与现有的算法，不阻止启动。为此使用启动时读到的签名凭据；任一 store 读取失败或超时就不作比对，只记一条 WARN 说明没有检查，其中只写错误类型，不写错误原文；启动照常。这时默认凭据是否已改变也没有检查。存储在数据库里的 client 不在检查之列，静态资源的列表互相冲突也不告警。
- **一次请求只选一次**：wicket 端点处理一个请求时，对同一组允许的算法始终用同一把凭据，中途轮换从下一个请求起生效。容器装配的服务共用这一选择；宿主自行构造多个 `services/impl.KeyMaterialService` 时各选各的，凭据来源相同的，须对每个调用 `ShareSelections` 并传入同一个指针，它应指向宿主自己的非空对象，例如配置对象；传 nil 或不可比较的值等于不共用。宿主自己的 handler 每次都取当前凭据；在哈希与签名之间算法若已改变，返回错误，不签出令牌。
- **`s_hash`**：授权码流程在签发授权码时算好它，`state` 原文不保存。兑换时若签名算法已换成哈希长度不同的一种（如 RS256 换成 ES384），ID Token 省略 `s_hash`，并记一条 WARN。
- **刷新**：按 API 资源当前的列表重新计算，不沿用签发时的结果。资源停用后，只要还在令牌的受众里，它的列表仍然有效；已删除的资源不构成限制。宿主自己的 `TokenService` 若要限定 access token 的算法，应在 `CreateSecurityToken` 里设置。

**资源之间没有共同算法**时，请求以 `invalid_target` 失败，并记一条 WARN（`clientId`，以及各资源的名称与列表）：

- 令牌端点答 400。授权码与 CIBA 的 `auth_req_id` 已经用掉；refresh token 不消耗。
- 没有带 `resource` 的授权请求，在用户登录并同意之后、签发授权码之前检查，以 `invalid_target` 送回 client。用户在同意页去掉冲突的 scope 时照常签发；`prompt=none` 下需要登录或同意时，先答 `login_required` 或 `consent_required`。使用 reference token 的 client 不检查。推送的授权请求被拒绝后不能再用。

首选的办法是让这些资源的列表有共同算法。做不到时，client 能否自行解决取决于授权方式：

| 授权方式 | 改请求能否解决 |
|----------|----------------|
| 授权码、混合流程 | 能，授权请求与令牌请求都要带 `resource`；只在令牌请求里带仍是 `invalid_target` |
| CIBA | 能，发起请求与令牌请求都要带 `resource` |
| client credentials、密码授权 | 能，令牌请求带一个 `resource` |
| 设备码 | 不支持 `resource`，只能减少 scope |
| refresh token，授权时带过 `resource` | 能，刷新时带其中一个 |
| refresh token，授权时只用 scope | 能，刷新时用 `scope` 去掉冲突资源的 scope；要保留全部 scope，须让列表有共同算法 |

## 自动签名密钥管理（默认关闭）

启用后由 wicket 生成、发布、轮换签名密钥，不再使用宿主的签名凭据。配置入口是 `WicketOptions.KeyManagement`，密钥记录存放在 `ServerConfig.SetRecordStore` 注入的存储里，私钥经容器的[数据保护](#数据保护aead默认关闭)加密：

```go
root, err := di.NewRoot()
if err != nil {
	return err
}
cfg := root.ServerConfig()
cfg.SetRecordStore(records) // 各实例共用的密钥存储
cfg.EnableDataProtection()
cfg.SetDataProtectionKey(key) // 各实例相同，至少 32 字节随机数

options := godi.GetRequired[*config_options.WicketOptions](root)
options.KeyManagement.Enabled = true
// 其余注入与配置照常
cfg.Freeze()
```

`Freeze()` 读取一次 `KeyManagement` 并保存副本，签发、公钥集合与高安全档位检查都用这一份；之后再改选项、再次调用 `Freeze()` 都不起作用。`cfg.KeyManagementEnabled()` 报告结果。`Freeze()` 失败时密钥管理保持未启用，宿主可以改正 `KeyManagement` 的字段后再次调用；`ServerConfig` 的设置方法则和其他失败一样，不能再用。

`Freeze()` 不访问密钥存储，也不生成密钥；第一把密钥在首次签名或读取公钥集合时生成。要在接流量之前确认能签名，可在 `Freeze()` 之后调用 `root.Ptr_Manager().SigningCandidates(ctx)`。`root.Close()` 先关闭密钥管理器，再关闭密钥存储，此后管理器的调用返回 `keymgmt.ErrClosed`。

### 选项

| `KeyManagementOptions` 字段 | 默认值 | 含义 |
| --- | --- | --- |
| `AllowedAlgorithms`、`DefaultAlgorithm` | `[RS256]`、`RS256` | 允许签名的算法，以及新密钥的算法。支持 RS256、RS384、RS512、ES256、ES384、ES512，不支持 PS* 与 EdDSA |
| `RotationInterval` | 90 天 | 每把密钥的签名期限 |
| `ActivationLeadTime` | 24 小时与轮换周期四分之一中较短的 | 新密钥至少先发布这么久才签名，至少按 `CacheTTL` 加 `ClockSkew` 计。轮换时通常再早半个提前量建出，见[运行中的行为](#运行中的行为)。它也决定密钥存储不可用时还能签名多久 |
| `RetentionDuration` | 14 天 | 停止签名后公钥继续发布的时间，应覆盖最长的令牌寿命，加上故障期间沿用旧快照的期限与 `ClockSkew` |
| `CacheTTL`、`ClockSkew` | 各 5 分钟 | 重新读取密钥存储的间隔；任意两个实例之间允许的时钟差 |
| `AutoCreate` | 开启 | 没有可用密钥时是否新建。关闭后仍会为可用的密钥提前建后继，但一把可用的都没有时签名失败 |
| `AllowUnencryptedKeys` | 关闭 | 接受只编码的数据保护，见下 |

### Freeze 的检查

启用时以下任一项不满足，`Freeze()` 都会 panic，消息以 `key management cannot be served: ` 开头，一次列出全部问题：

- **选项无效**：算法集合为空，含不支持的算法，默认算法不在集合内，时间为负，或提前量不短于轮换周期。
- **同时配置了签名凭据**：两种来源只能选一种。去掉 `SetSigningCredentialStores`，或把 `Enabled` 设为 false。`SetValidationKeysStores` 的公钥可以并存，会与自动密钥一起发布。签名凭据只在 `Freeze()` 时检查一次：`SetSigningCredentialStoresProvider` 的函数当时返回空、之后才返回凭据的，那些凭据不会用来签名，也不会报错。
- **数据保护提供者还原不出原数据。**
- **注入了密钥存储，而数据保护只编码**：能读存储的人就能读出私钥。应调用 `EnableDataProtection` 与 `SetDataProtectionKey`，或给 `KeyManagement.Protector` 设一个加密的提供者。确实要接受时设 `AllowUnencryptedKeys`，`Freeze()` 改为记 WARN；高安全档位下它不起作用。
- **注入了密钥存储，而数据保护用的是随机密钥**：重启后存储里的私钥全部解不开。应调用 `SetDataProtectionKey`；开发环境也可以不注入密钥存储。此项没有放行开关。宿主把容器的数据保护再包一层、设为 `KeyManagement.Protector` 时，这项检查认不出随机密钥，须自己调用 `SetDataProtectionKey` 设固定密钥。

检查只能认出常见编码（原样、十六进制、base64），通过检查不等于加密可靠。

以下情形只记 WARN：

- **没有注入密钥存储**（已声明 `AllowInMemoryFallback()`）：密钥只在内存中，重启后已签发的令牌全部验不过，多个实例各签各的。只适合开发环境。
- 提前量过短，密钥存储不可用后不到 1 小时就会停止签名。
- 静态列表中的 client 或 API 资源登记了算法，而其中不含 `DefaultAlgorithm`。管理器只生成默认算法的密钥；要满足它们，须自行写入并轮换该算法的密钥，并开启 `AllowMultipleActive`，否则相应的 ID Token 或 JWT access token 请求失败。

### 运行中的行为

- 对密钥存储的要求、存储故障期间的行为、密钥数量上限与人工处理，见[存储持久化接入指南 · 签名密钥存储](./storage-persistence-guide.md#签名密钥存储)。
- 没有可用的签名密钥时，令牌端点与 discovery 返回 500，JWKS 端点照常返回公钥。
- 轮换由请求触发，没有定时任务。长时间没有请求的部署可能错过提前发布的时间，应让探活请求定期访问 JWKS 端点，间隔不超过提前量的一半（默认 12 小时）。
- **后继密钥的时间安排。** 旧密钥到期前「提前量的一倍半，加 `CacheTTL` 的两倍，加 `ClockSkew`」时建出下一把，默认为 36 小时 15 分；它从旧密钥到期前 15 分钟（`CacheTTL` 的两倍加 `ClockSkew`）起签名，签满一个轮换周期。旧密钥提前退役（被撤下、私钥解不开或有效期被改短）时，默认算法的后继不再等这个时刻，公布满提前时间就立即起签；尚未公布满的仍要等满，除非没有任何可用的密钥。提前建出只延长发布时间，不缩短轮换周期，密钥总数不增加。默认配置下，未到期的密钥平时 1 把，每次轮换前约 36 小时为 2 把；停止签名的公钥再发布 14 天，因此 JWKS 最多 2 把，宿主自己写入的另计。轮换周期不足提前量的两倍加上述 15 分钟时，多出的那半个提前量缩短为「轮换周期减提前量再减 15 分钟」的一半（不低于零），探活间隔也须不超过缩短后的时间。不要再加上那 15 分钟：探活可能读到缓存中的快照，新密钥会因此晚一些才建出。
- discovery 的 `id_token_signing_alg_values_supported` 只列当前能签的算法。只允许 ES256 时不含 RS256，**这不符合 OpenID Connect Discovery 1.0 §3 与 Core 1.0 §15.1 对 RS256 的要求**，是有意的偏离：宣告一个签不了的算法只会更糟。没有登记签名算法、默认按 RS256 验证 ID token 的 client 会失败，切换前须逐个改为 ES256。
- 不带算法列表的请求优先用 `DefaultAlgorithm` 的密钥。其他算法的密钥只有 `Priority` 更高时才会取代它，也不影响它的轮换。默认算法的密钥全部过期时（通常因为长时间没有请求），由其他算法的有效密钥签名，直到它将到期，期间每小时记一条 WARN。那把密钥若不到期，默认算法的密钥不会重建。要恢复，写入一把默认算法的密钥。
- **请求过于稀疏时会暂时改用其他算法。** 这只在存储中另有其他算法的可用密钥时发生，探活间隔符合上述要求就不会出现。默认配置下，请求间隔超过 12 小时 15 分（半个提前量加 15 分钟；这是理论上的界限，部署仍按 12 小时设置）时，默认算法的新密钥可能建得太晚，旧密钥到期时还没有公布满提前时间，这期间由其他算法的密钥签名。它不是只影响一个请求，而是持续到新密钥公布满为止，期间请求再密集也不会缩短；最长约为请求间隔减 12 小时 15 分，例如间隔 18 小时时可达将近 6 小时。旧密钥到期前一直没有请求、新密钥没有建出的，按上一条处理。没有登记算法列表、又只接受默认算法的 client，在这段时间里无法完成登录；只接受默认算法的 API 也会拒绝令牌。存储中没有其他算法的密钥时，改为提前启用没有公布满的新密钥，尚未重新读取 JWKS 的依赖方会暂时验不过它签的令牌。
- **首次启用时先后有别。** 先启用并访问一次，确认 JWKS 中已有 `DefaultAlgorithm` 的密钥，再写入其他算法的密钥。次序反了，管理器不会新建默认算法的密钥，所有没有算法列表的请求都由先写入的那把签名，直到它将到期；它若不到期就一直如此，期间每小时记一条 WARN。必须在启用前写入时，同时写一把默认算法的密钥，它的 `CreatedAt` 须早于其他算法的密钥。两把都没有公布满提前时间时，由 `CreatedAt` 较早的一把签名；默认算法那把若较晚，没有算法列表的请求会先用另一种算法签名，到它公布满提前时间（默认 24 小时）才换回来。事后补救也是写入一把默认算法的密钥：公布满提前时间后改由它签名，它有到期时间的，此后照常轮换。
- 修改 `DefaultAlgorithm` 通常在下次轮换时生效。但存储中若另有宿主写入的长寿命密钥，修改当天就会改用那把密钥的算法，既不是旧默认也不是新默认。因此修改之前先写入一把新算法的密钥，等它公布满提前时间再改。
- 停用后仍可用 `root.Ptr_Manager().ExportValidationMaterial(ctx)` 导出旧公钥，须在 `Freeze()` 之后调用。

### 从宿主凭据切换

1. **先发布新公钥。** `Enabled` 保持 false，签名仍用原凭据。用将来要用的密钥存储、数据保护密钥和选项直接构造一个 `keymgmt.Manager`，把它的公钥与原验证公钥一起注入，部署到**全部**实例：

   ```go
   // managedKeys 把管理器的公钥作为 storage.ValidationKeysStore 提供。
   type managedKeys struct{ manager *keymgmt.Manager }

   func (s managedKeys) GetValidationKeys(ctx context.Context) ([]*models.SecurityKeyInfo, error) {
   	return s.manager.ValidationKeys(ctx)
   }
   ```

   ```go
   protection, err := impl.NewAEADDataProtectionProvider(key) // services/impl；key 与将来的 SetDataProtectionKey 相同
   if err != nil {
   	return err
   }
   manager := keymgmt.NewManager(keymgmt.Config{
   	Enabled:           true,
   	AutoCreate:        true,
   	AllowedAlgorithms: []string{keymgmt.AlgRS256},
   	DefaultAlgorithm:  keymgmt.AlgRS256,
   }, records, protection, nil, nil, logger)
   cfg.SetSigningCredentialStores(hostSigning)
   cfg.SetValidationKeysStores([]storage.ValidationKeysStore{hostValidation, managedKeys{manager}})
   ```

2. **等待**一个 `CacheTTL`、`Discovery.ResponseCacheInterval` 与依赖方的 JWKS 缓存时间之和，建议 24 小时。
3. **启用。** 去掉 `SetSigningCredentialStores` 与第 1 步的管理器（并 `Close` 它），设 `Enabled = true`，**保留原验证公钥**，滚动部署。签名用的就是第 1 步已发布的密钥，新旧实例签发的令牌在任何实例上都能验证。需要退回时恢复第 1 步的配置。
4. 从最后一个旧实例停止签名起，等过最长的令牌寿命加 `ClockSkew`，再移除原验证公钥。

登记了 `AllowedIdentityTokenSigningAlgorithms` 的 client 与登记了 `AllowedAccessTokenSigningAlgorithms` 的 API 资源，须先确认其中包含 `DefaultAlgorithm`。

**退回宿主凭据**时顺序相同：先用 `ExportValidationMaterial` 导出自动密钥的公钥，经 `SetValidationKeysStores` 发布，直到自动密钥签发的令牌全部过期。

**退回 v0.18.0 或更早版本**前也要先完成上面的切换：那些版本经 `di.NewRoot()` 装配时不会使用自动密钥，没有签名凭据就签不出令牌，没有发布自动密钥的公钥，已签发的令牌就验不过。

### 撤下泄露的密钥

1. **确定范围。** 数据保护密钥或整个密钥存储泄露时，`active`、`candidate`、`retained` 记录都算泄露，不要漏掉尚未启用的 `candidate`。只泄露单把私钥时，只处理那一条，但要先判断后继是否一并泄露：
   - 用 `List` 可看出有没有后继，即 `DefaultAlgorithm` 的 `candidate`；记录里看不出它是否泄露。
   - 后继尚未签名时，私钥也会解到每个实例的进程内存里，其他算法的 `active` 与 `candidate` 同样如此。只有能确定泄露的仅是那一把（例如只导出过它）时，才可保留后继。
   - 经进程内存或主机泄露，或者范围不明时，把后继一并撤下，其他算法的可用密钥也按泄露处理。先停掉受影响的实例再撤，否则它新建的密钥可能同样泄露。数据保护密钥也可能泄露时，按数据保护密钥泄露处理。
2. **先确保有后继。**
   - 数据保护密钥泄露：先在**全部**实例上换成新的保护密钥，停掉所有旧实例，确认新实例已能签名，再做第 3 步。换到一半就撤，还没更换的实例会立即新建一把仍用泄露的保护密钥加密的密钥。
   - 只泄露单把私钥、`AutoCreate` 开启：撤下后，管理器在下次刷新自动新建。新密钥可能来不及提前发布，依赖方须重新读取 JWKS。**存储中另有其他算法的可用密钥时不会自动新建默认算法的密钥**，撤下的同时须写入一把 `DefaultAlgorithm` 的密钥，写成 `candidate`；它公布满提前时间之前，没有算法列表的请求由其他算法的密钥签名，影响见上文[运行中的行为](#运行中的行为)。
   - 已有未泄露的后继时，不论 `AutoCreate` 是否开启，只撤下泄露的那把，后继公布满提前时间后立即起签；没有其他可用的密钥时不等公布满就起签，依赖方须重新读取 JWKS。**不要再写入 `active`**：只要存在默认算法的 `active`，即使它还没有公布满，后继也不会顶上，恢复反而变慢，要从写入时起再等满提前时间。确需写入时写成 `candidate`，它不妨碍后继。
   - 后继也一并撤下时，先撤后继，再撤正在签名的那把，以免后继在两次更新之间被启用。之后怎样恢复，取决于存储中还有没有可用的密钥：
     - 一把都没有（其他算法的也撤下了）：`AutoCreate` 开启时，下次刷新自动新建并立即签名；关闭时按下一条用临时管理器新建。依赖方须重新读取 JWKS。
     - 还有其他算法的可用密钥：如上所述写入一把 `DefaultAlgorithm` 的 `candidate`，从写入时起公布满提前时间（默认 24 小时）后由它签名，其间由其他算法的密钥签名。
   - `AutoCreate` 关闭：用同一密钥存储和（新的）保护密钥临时构造一个 `AutoCreate` 为 true 的 `keymgmt.Manager`，调用一次 `SigningCandidates` 后 `Close`。换了保护密钥的，在启动新实例之前就做，没有空窗；只泄露单把私钥的，须在第 3 步之后做，其间签名短暂中断。**存储中另有其他算法的可用密钥、而默认算法的都已撤下时，临时管理器也不会建出默认算法的密钥**，要手工写入一把，写法同上。
3. **撤下受影响的记录。** 经 `Update` 改为 `retired`，版本冲突时重读重试。数据保护密钥或存储泄露时，范围是除新保护密钥下建立的记录以外的全部 `active`、`candidate`、`retained`。完成后再 `List` 一次，确认没有漏掉或新出现的。不要直接删除，也不要只改为 `retained`。
4. **重启全部实例**，丢弃内存中的旧快照。不重启时，存储正常则最迟一个 `CacheTTL` 后停用；存储故障时，旧快照会继续使用泄露的密钥，默认最长 23 小时 55 分。
5. 依赖方在自己缓存的 JWKS 过期之前仍可能信任旧公钥。要立即失效，须通知依赖方，或同时撤销授权。
6. 由这些密钥签发、尚未过期的令牌从此验不过，这是目的。
7. 等过一个 `CacheTTL` 加 10 秒，并确认没有未重启的实例后，才可从存储和备份中删除这些记录。

曾以可读形式保存过的私钥应视为已暴露：开启加密并建出新密钥后，等旧密钥签发的令牌全部过期，再把旧记录改为 `retired` 并删除；怀疑已泄露时直接按以上步骤处理。

## 请求/响应模型

### 令牌请求（Token Endpoint）

```
POST /connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=<authorization_code>
&redirect_uri=<registered_uri>
&client_id=<client_id>
&client_secret=<secret>
&code_verifier=<pkce_verifier>
```

- 只接受 `POST`（其他方法 405，带 `Allow: POST`）与 `application/x-www-form-urlencoded` 请求体（其他内容类型或缺 `Content-Type` 时 415，空体）。两项检查在开关之后、表单解析与客户端认证之前；此前这类请求答 400。CIBA 端点（`/connect/ciba`）相同。
- CIBA 端点（`/connect/ciba`）的客户端认证失败与撤销端点一致（CIBA Core §13、RFC 6749 §5.2）：认证基础设施不可用 → 500 固定体，不看 `Authorization` 头；除此之外，认证失败一律返回 `{"error":"invalid_client"}`（`application/json`，带 `Cache-Control: no-store` 等禁止缓存的头），请求带 `Authorization` 头时为 **401** 并带 `WWW-Authenticate`（Basic 方案或无法识别的方案为 `Basic realm="wicket"`，其他方案回写方案名），未带该头（凭据在请求体或缺失）时为 **400**。与令牌端点不同，解析不出 client 也答 `invalid_client`（此前答 400 `invalid_request`），令牌端点对此答 400 `invalid_request`。
- CIBA 端点（`/connect/ciba`）请求校验中的服务端故障——资源 store 失败、存储 backchannel authentication request 失败、生成其请求 ID 失败——不是客户端过错：一律答 hosting 中间件的 500 固定体（`Internal Server Error\n`，带 `Cache-Control: no-store`，不含错误文本），不再以 400 携带存储错误原文；validator 记一条 Error，属性只有 `clientId` 与一个原因属性，不记请求参数：资源 store 失败与存储失败记 `errorType`（存储错误的 Go 类型，不含其原文，DW-614），生成请求 ID 失败记 `error`。这些情形都不存储请求。受理不发送 ping 通知，通知地址是否可达不影响响应，见「[CIBA 决定与 ping 通知](#ciba-决定与-ping-通知)」。
- `EnableTokenEndpoint=false` 时，端点对任何请求都返回 404，discovery 不宣告 `token_endpoint`（generator 不写入该键，宿主以同名自定义条目写入的值同样被撤下，见上文"Discovery 文档结构"一节"按装配事实过滤"的说明）。默认为 `true`。开关的检查顺序、不联动与直接构造 handler 的情形见上文"端点列表"之后关于端点开关的说明。
- 客户端认证失败（RFC 6749 §5.2）：认证结果为 `invalid_client` 且请求带 `Authorization` 头时，返回 **401**、`{"error":"invalid_client"}`（不含 `error_description`），带 `WWW-Authenticate`（Basic 方案或无法识别的方案为 `Basic realm="wicket"`，其他方案回写方案名）。三个认证器（共享密钥、`private_key_jwt`、mTLS）与 `RequireClientCredentialsAuthentication()` 的拒绝都适用；`RequireNonce` 下带 `DPoP` 头的请求同时带新 `DPoP-Nonce`。以下仍为 **400**：凭据在请求体或缺失（未带 `Authorization` 头）时的 `invalid_client`；客户端认证阶段的 `invalid_request`（请求中解析不出 client：`Authorization: Basic`（方案名不区分大小写）的 base64 无效时一律如此；缺 `:` 或 client id 为空的 Basic 头视为未带凭据，转而读取请求体，请求体也没有 client 时才落到这里，否则按请求体凭据认证，失败时因带 `Authorization` 头而答 401）；认证成功之后由请求校验或令牌签发产出的 `invalid_client`（如 client 的协议类型不符）。认证基础设施不可用 → 500 固定体，不看 `Authorization` 头。上述 401 与 400 响应都是 `application/json`，带 `Cache-Control: no-store` 等禁止缓存的头。
- 授权码只能兑换一次：授权码在兑换时被原子取出，再次兑换得 400 `invalid_grant`。已知限制：再次兑换不撤销第一次兑换已签发的令牌（RFC 6749 §4.1.2 对此为 SHOULD）。JWT access token 没有服务端状态，在到期前仍然有效；OpenID 一致性套件的 `attempt-reuse-authorization-code-after-one-second` 模块因此记 WARNING。
- 除 `resource` 外，已知参数在请求体中出现多次时答 400 `invalid_request`，在客户端认证之前检查，其中有空值也算。不认识的参数不检查。已知参数出现在网址里时，即使只有一次也答 400 `invalid_request`，见「[客户端认证方式](#客户端认证方式)」一节的「参数只放请求体」。
- 缺 `grant_type`，或缺该授权类型必需的 `code`、`redirect_uri`、`username`、`password`、`refresh_token`、`device_code`、`auth_req_id` 时，答 400 `invalid_request`。没有值等于没有给出。这时授权码不会被用掉。缺 `code_verifier` 仍答 `invalid_grant`。

#### 刷新时缩小 scope

刷新请求可以带 `scope`，取原授权的一部分（RFC 6749 §6）：

| 请求 | 结果 |
| --- | --- |
| 不带 `scope` | 原授权的全部 |
| 原授权的一部分 | 本次的 access token 只含这些 scope、相应的受众与声明；不含 `openid` 时不返回 ID Token |
| 含原授权之外的 scope | 400 `invalid_scope`，refresh token 不会被用掉 |
| 同时带 `resource`，而该资源没有剩下任何 scope | 400 `invalid_target` |
| 不带 `resource`，所要的 scope 都只属于隔离资源（`RequireResourceGap=true`） | 400 `invalid_target`，refresh token 不会被用掉，`error_description` 为 `The requested scope belongs only to isolated resources`。只有原授权用 `resource` 指明过该资源的，才在刷新时带上它；其余带上也答 `invalid_target`，须带 `resource` 重新授权 |

最后一行只适用于带了 `scope` 的刷新。所要的还有其他 scope 时照常签发，去掉只属于隔离资源的；只剩 `offline_access` 也算。

缩小只对本次有效。refresh token 保留完整授权，下一次不带 `scope` 又得到全部；各种消费处置下都一样。

client 可以放心使用的范围是当初签发响应里的 `scope`。签发时带了 `resource` 的，它可能比 client 请求的少；密码授权的原授权也随之变小，授权码流程的则不变。

原授权中有 scope 被撤下（client 不再允许，或已停用）时，刷新照常进行，只是不含它，响应的 `scope` 写明实际范围；加回后又能得到。撤下期间签发的 access token 不会存为以后刷新的起点，因此某个资源若还没有保存过令牌，在 scope 加回之前，它的令牌每次刷新都重新装配，声明取当时的值，与对它开启 `UpdateAccessTokenClaimsOnRefresh` 相同。除 `offline_access` 外没有剩下 scope，或 client 不再允许 `offline_access` 时，答 `invalid_grant`，用户须重新登录。

### 资源指示（RFC 8707）

client 用 `resource` 参数指明令牌要面向的 API 资源（其 `Name`，绝对 URI）。授权请求、PAR、request object 与 CIBA 请求可带多个，令牌请求只带一个；设备授权不支持。`ApiResource.RequireResourceGap=true` 的资源（下称隔离资源）只在令牌请求指明它时才进入令牌的受众。

**令牌面向哪些资源**

| 令牌请求 | 受众与 scope |
|---|---|
| 带 `resource` | 只面向该资源，scope 只含该资源的 scope 与 `offline_access`。用授权码、CIBA 请求或 refresh token 换取时，它须在原请求的 `resource` 之中，否则答 `invalid_target`；原请求没有指明任何资源的，刷新时也不能再指明 |
| 不带 `resource` | 面向授权范围内的非隔离资源。只属于隔离资源的 scope 去掉；identity scope、`offline_access` 与不属于任何 API 资源的 scope 保留。没有资源时令牌不含 `aud`。CIBA 首次兑换例外：请求只指明了一个资源时，等同于带上它 |

令牌与请求的 scope 不同时，以响应的 `scope` 为准。

**授权请求带 `resource`**：只属于未选中资源的 scope 不进入授权，请求照常继续，由响应的 `scope` 告知。identity scope、`offline_access`、不属于任何 API 资源的 scope 与至少属于一个选中资源的 scope 保留。是否属于某个资源按解析后的 scope 名称判断。建议 client 在授权请求里列出要调用的每个资源。

**部分同意**：用户同意后，授权只保留至少有一个已同意 scope 的所请求资源。其余资源在兑换或刷新时指明，答 `invalid_target`。资源全部被拒而仍有其他 scope 时，授权照常成功。`offline_access` 只有在请求与同意都含时才授予，同意页多提交的不算。请求带 `resource` 且含 `offline_access`、而用户没有同意 `offline_access` 时，未列入 `resource` 的资源及只属于它们的 scope 不进入授权；记住的同意不受影响。一个 scope 都不剩时答 `access_denied`，带回 client 的 redirect URI。替换授权交互生成器（`responses.AuthorizeInteractionResponseGenerator`）的宿主须自行收窄。

**授权端点签发的 access token**（`response_type` 含 `token`）：

- 不面向隔离资源，不论请求是否带 `resource`；受众与 scope 等于不带 `resource` 的令牌请求所得，响应的 `scope` 是该令牌的 scope。hybrid client 须用授权码在令牌端点带 `resource` 换取隔离资源的令牌。
- 除 `offline_access` 外没有 scope 可用时，不签发令牌，以 `invalid_target` 答复，按请求的 `response_mode` 带回 client 的 redirect URI，并带 `state` 与（启用时的）`iss`。`prompt=none` 时相同，client 须处理。hybrid 请求也不返回授权码。
- 只有 client 与 redirect URI 校验通过之后才会这样带回。校验阶段发现的 `invalid_target`（未知资源、implicit 请求带 `resource` 等）仍显示错误页。

**未列入 `resource` 的非隔离资源**：以下条件同时成立时，令牌也会面向授权请求没有列出的非隔离资源：

- 授权请求带了 `resource`；
- 已授予的 scope 也属于该非隔离资源；
- 令牌来自不带 `resource` 的刷新；或者请求含且用户同意 `offline_access`，而令牌来自不带 `resource` 的授权码兑换，或由授权端点签发。

例：R1、R2 都不隔离且都含 scope `sh`，授权请求为 `resource=R1`、`scope=openid sh offline_access`，不带 `resource` 兑换或刷新得到面向 R1 与 R2 的令牌，带 `resource=R1` 只面向 R1。

这是有意的设计：refresh token 代表整个授权，不带 `resource` 时换取面向非隔离资源的通用令牌，client 因此可以只为隔离资源写 `resource`。它偏离 RFC 8707 §2 的一条 SHOULD，即把受众限制在 `resource` 指明的资源；scope 仍限于 client 允许且用户同意的范围。受众含多个资源的 bearer token 可以被其中一个资源转用于另一个（§3）。需要严格限制时，把这些资源设为 `RequireResourceGap=true`，代价是它们的令牌须带 `resource` 逐个换取。

**内省**：

- 隔离资源发起内省时，令牌的 `aud` 必须含有它的 `Name`（逐字节相同），否则答 `{"active":false}`。没有 `aud` 的令牌同样如此。
- 其他资源不在 `aud` 中、而 `aud` 含有隔离资源时，也答 `{"active":false}`，已停用的隔离资源也算。为此会读一次资源 store，读取失败答 500。
- 回答与无效令牌相同，不说明原因。日志记一条只含发起查询的资源名称的 Warn。
- 宿主的 `TokenService` 自己写受众时，须包含每个要接受该令牌的隔离资源；`aud` 含有隔离资源时，还须包含其他要接受它的资源。
- 直接构造 `IntrospectionHandler` 的宿主须调用 `SetAudienceResourceStore`，否则只有第一条生效：发给隔离资源的令牌，仍会被共用 scope 的其他资源接受。首次遇到需要查询的请求时，每个 handler 记一条 Warn `Introspection does not check whether the token audience names isolated API resources: call SetAudienceResourceStore`；logger 为 nil 时没有提示。
- 宿主自己的资源 store 按名称查询时须返回已停用的资源，否则停用隔离资源会放宽第二条。

经内省判断时，隔离因此在两侧都成立。要取得隔离资源的令牌，授权请求（或 CIBA 请求）与令牌请求都要带 `resource`；client credentials 只有令牌请求；设备授权不支持。

**`RequireResourceGap` 目前的限制**：

- 开启隔离不改变已保存的受众：未开启 `UpdateAccessTokenClaimsOnRefresh` 时，刷新沿用随 refresh token 保存的 `aud`，只去掉不再授予的 scope（宿主的 `TokenService` 自行加入的 scope 保留）；请求自己[缩小 scope](#刷新时缩小-scope) 时才去掉该资源。缩小到的 scope 若由后来隔离的资源与别的资源共用，受众仍保留该资源；它本来就在保存的受众里，没有扩大权限。开启隔离后应[撤销旧授权](#按用户撤销授权)，或为 client 打开 `UpdateAccessTokenClaimsOnRefresh`。
- 已签发的 JWT access token 有效到过期。
- 在本地验证 JWT 的资源服务器不经过内省，须自己检查 `aud`。
- 两个非隔离资源之间不检查受众：共用 scope 时，发给其中一个的令牌，另一个内省也得 `active=true`。
- `aud` 中查不到的名称不算隔离资源。隔离资源改名或删除后，发给旧名称的令牌在过期前可能被共用 scope 的资源接受，应先撤销授权。
- 资源服务器缓存的内省结果由它自行过期。
- userinfo 不检查受众。隔离资源不要在 `Scopes` 里列出 `openid`。

### 令牌响应

```json
{
  "access_token": "<jwt_or_reference>",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "<opaque_handle>",
  "id_token": "<jwt>"
}
```

- `access_token` 的形态由 client 的 `AccessTokenType` 决定，取值为 `wicket.AccessTokenTypeJwt`（默认）或 `wicket.AccessTokenTypeReference`。取 Jwt 时是自包含的 JWT；取 Reference 时是由 64 个大写十六进制字符组成的不透明句柄（不含 `.`），令牌本身写入 `ReferenceTokenStore`。两种形态下 `token_type`、`expires_in`、`scope`、`refresh_token` 的规则相同，`id_token` 恒为 JWT。授权端点在 `response_type` 含 `token` 时签发的 access token 同样随该配置为句柄。
- 句柄可经内省查询（有效时 `active=true`）、可用于 userinfo、可由所属 client 在撤销端点立即撤销；撤销 refresh token 时，同一用户、同一 client 的全部句柄一并失效（范围按用户与 client 计，含该用户在同一 client 下其他登录取得的句柄）。refresh 换发每次签发新句柄，不撤销此前签发的句柄。资源侧不能在本地验证句柄，须改用内省；`auth/jwt` 的 bearer 认证方案只接受 JWT，不接受句柄。
- refresh 换发的形态与所属 client 按兑换时 client 的当前配置决定：`UpdateAccessTokenClaimsOnRefresh` 关闭时，换发仍复用随 refresh token 保存的 access token 模型（声明取自保存值，再按兑换时的登记收窄，见「[令牌里的用户声明](#令牌里的用户声明)」），但其 `AccessTokenType` 与 `ClientId` 取当前 client 的值；开启时每次换发按当前配置重新装配。因此 client 改为 Reference 后，此前（含升级前）签发的 refresh token 下一次兑换即换得句柄，本地验证 JWT 的资源服务器此后会收到句柄、须改用内省；client 改回 Jwt 时同理换得 JWT。切换不追溯已签发的令牌：已签发的 JWT 在过期前继续有效且不可撤销，已入库的句柄在过期或被撤销前继续有效。复用保存模型时 `jti` 是否签发同样按兑换时 client 当前的 `IncludeJwtId` 决定：开启时每次换发生成新的 `jti`，关闭时换发的令牌不带 `jti`（保存模型上此前签发留下的 `jti` 不进令牌）；JWT 与句柄（及其内省结果）相同。换发只改签发出去的副本：`UpdateAccessTokenClaimsOnRefresh` 关闭时，随 refresh token 保存的模型（含声明、`jti` 与各字段）原样写回；开启时写回重新装配的模型，但本次[缩小了 scope 或有 scope 撤下](#刷新时缩小-scope)时，仍写回原先保存的。
- 签发句柄时 `ReferenceTokenStore` 写入失败则不签发任何令牌（不退回 JWT），端点按基础设施错误返回非 200 与固定文本；store 的错误文本不进入响应与 wicket 日志，wicket 只记录 client id、故障分类与错误类型，具体原因须由宿主的 store 自行记录（其错误文本与日志不应包含句柄或记录内容）。access token 入库后同一请求的后续步骤失败时，已入库的记录不回滚，其句柄从未交出。

- 自定义令牌请求校验器在 `Result.CustomResponse` 中给出的字段与标准字段并列输出。标准字段总是优先；没有签发的 `id_token`、`refresh_token` 不能由自定义字段给出，`error`、`error_description`、`error_uri` 不出现在成功响应中。

各实例的时钟可以相差 60 秒以内：校验本服务器签发的令牌时，签发时间与生效时间容忍 60 秒，过期时间不容忍。

**JWT 的长度上限。** 访问令牌、ID Token 与 request object 的长度受 `InputLengthRestrictions.Jwt`（默认 51200 字节）限制，签发时却不拒绝。声明过多的令牌照常签发，并记一条 WARN `issued a JWT longer than this server accepts`；这样的访问令牌在本服务器的 userinfo 与内省都算无效，ID Token 不能用作 `id_token_hint`。应减少令牌里的声明，访问令牌也可改用 reference token；确需更长时调大该值，它同时放宽 request object 的上限，见「[表单大小](#表单大小)」。

另有两个单独的上限，不随该值改变：授权端点与 CIBA 端点的 `id_token_hint` 用 `InputLengthRestrictions.IdTokenHint`（默认 4000），ID Token 超过它但未超过 `InputLengthRestrictions.Jwt` 时，签发不记 WARN；`client_assertion` 用 `clientassertion.Options.MaxAssertionBytes`（默认 16384），见 [private_key_jwt 接入指南](./private-key-jwt-guide.md)。

### 访问令牌的受众与 client 声明

**缺省受众。** 访问令牌只含不属于任何 API 资源的 scope 时没有 `aud`，资源服务器无从判断令牌是不是发给自己的（RFC 9068 §2.2 要求 `aud`）。请把 scope 登记到 `ApiResource`，或设 `EmitStaticAudienceClaim`，令牌的 `aud` 便是签发者标识。API 资源不要以签发者标识命名：否则不带 API 资源的令牌首次签发时用缺省签名凭据，刷新时却按该资源的算法列表选择。多个资源服务器都接受签发者为受众时，这个 `aud` 分不清令牌是给谁的，各资源服务器须再核对 `scope`。面向 API 资源的令牌不受该选项影响。刷新沿用首次签发时的受众，除非 client 开启了 `UpdateAccessTokenClaimsOnRefresh`。静态配置中有这样的 scope 时，启动记一条 WARN。

**与 RFC 9068 的差别。** JWT 访问令牌的 `typ` 是 `at+jwt`，但默认内容与 RFC 9068 §2.2 有几处不同。资源服务器用严格按该标准校验的库时，须注意：

- `aud`：可能没有，见上一段。
- `scope`：默认是字符串数组。设 `EmitScopesAsSpaceDelimitedStringInJwt` 后为标准规定的空格分隔字符串。它对整个服务端生效，开启前先确认所有资源服务器都能读这种格式。
- `sub`：`client_credentials` 签发的令牌没有 `sub`，也没有开关，资源服务器应以 `client_id` 识别调用方。标准要求有 `sub`，并建议此时用 client 的标识。
- `jti`：默认带。标准要求有它，不要把 `Client.IncludeJwtId` 设为 false。

**client 的声明。** `Client.Claims` 以 `ClientClaimsPrefix`（默认 `client_`）加名称写进访问令牌，值为字符串；ID Token 与 userinfo 不含它们。

- 令牌属于用户时，只有设了 `AlwaysSendClientClaims` 且前缀不为空才写入，因为没有前缀就分不清 `role=admin` 说的是 client 还是用户。用户已有同名声明时，以用户的为准，比较时不区分大小写。
- 前缀与名称拼起来可能正好是用户声明的名称，例如前缀 `r` 加 `ole`；用户没有 `role` 时，令牌里的 `role` 就是 client 的值。选前缀时要避开这种情况，默认的 `client_` 一般不会遇到。
- 加前缀后与协议声明或内省响应成员同名的不写入，例如默认前缀加 `id` 就是 `client_id`。比较时不区分大小写，因为有的 JSON 解析器（如 Go 的 `encoding/json`）会把 `Sub` 读成 `sub`。
- `Claims` 不能含 nil 元素，否则这个 client 的配置无效，请求答 `invalid_client`，日志写明原因。
- 刷新时按 client 当前的配置判断：已删除或改值的不再写入。但名称登记在 API 资源（或其 scope）的 `UserClaims` 里的，删除后刷新仍会保留，因为已保存的声明分不清是用户的还是 client 的；不要把 client 声明的名称登记进 `UserClaims`。新增的要等重新授权，或 client 开启了 `UpdateAccessTokenClaimsOnRefresh`。声明了 `AllowUnscopedTokenClaims()` 时，刷新保留全部已保存的声明，其中包括 client 的声明。
- JWT 访问令牌的内容 client 自己能读到，不要放机密。
- 静态 client 设了 `Claims` 时，启动各记一条 INFO，列出写入（`claims`）与没有写入（`leftOut`）的声明名，不含值。设了 `AlwaysSendClientClaims` 而前缀为空时，另记一条 WARN。

### 令牌里的用户声明

登录用户的声明不会全部进入令牌。access token 与 ID Token 按下表取主体上的声明；同名的多个值全部保留，顺序、取值与类型不变。

| 主体上的声明 | access token | ID Token |
|---|---|---|
| `sub`、`auth_time`、`acr`、`amr` | 有就带，无需登记 | 有就带，无需登记 |
| `iss`、`aud`、`exp`、`iat`、`nbf`、`jti`、`client_id`、`scope`、`cnf`、`nonce`、`at_hash`、`c_hash`、`s_hash`、`azp`、`reference_token_id` | 不取，登记了也不取；由服务端按本次请求写入 | 同左 |
| `sid` | 请求属于某个会话时为该会话的标识；否则保留主体的 `sid`，无需登记 | 同左 |
| 其他（`name`、`email`、`role`、`idp`、`tenant`、`act` 等） | 已授权的 API 资源或 API scope 在 `UserClaims` 里登记了该名称才带 | 已授权的身份资源在 `UserClaims` 里登记了该名称才带 |

- 名称区分大小写。两种令牌的登记互不借用：客户端申请 `email` 只让 ID Token 与 userinfo 带邮箱，access token 要带须在 API 上登记。
- 规则适用于全部授权类型，以及授权端点直接签发的令牌；`response_type=id_token` 时 ID Token 同样按已授权的身份资源带声明。

```go
orders := models.NewApiResource()
orders.Name = "orders"
orders.Scopes = []string{"orders.read"}
orders.UserClaims = []string{"role"} // 授权了 orders 的 access token 带 role
```

- API scope 的 `UserClaims` 只在该 scope 列入某个已启用的 API 资源的 `Scopes` 时生效。没有列入的 scope 仍可授权，也出现在令牌的 `scope` 里，但它登记的声明不进令牌。
- 用 `resource` 参数（RFC 8707）限定资源时，只有选中的资源的登记起作用。
- 刷新按兑换时的登记收窄。`UpdateAccessTokenClaimsOnRefresh` 关闭时，令牌只含签发时保存的声明中仍获登记的那些：撤掉登记，下一次刷新就不再带；补上登记，只有保存的声明里本来就有的才会出现。开启时从 refresh token 的主体重新装配，补登记立即生效。
- 密码授权与扩展授权的结果主体同样适用。`WithGrantValidationResultSubject` 总会写入 `idp`，资源服务器要用须登记。

**自定义选择**（只适用于自行拼装服务的宿主，见「[自定义校验与扩展](#自定义校验与扩展)」）：`services.ClaimsService` 决定带哪些声明。上表中由服务端写入的名称与 `sid` 不归它决定，返回了也会去掉。它返回错误则不签发令牌。刷新且未开启 `UpdateAccessTokenClaimsOnRefresh` 时，会再调用一次 `GetAccessTokenClaims`，结果与保存的声明取交集：

- 这次的主体已认证，但只含随 access token 保存的声明，不含 `sid` 与由服务端写入的声明。首次签发时没有放行的声明不在其中，由它推导出的声明（例如由 `employee_id` 推出 `department`）这时推不出来，会从令牌里消失。需要完整主体的，对该 client 开启 `UpdateAccessTokenClaimsOnRefresh`。
- 值按 JSON 语义比较，输出保存的那一份：store 以 JSON 存取后，`int64` 读回为 `float64`、`[]string` 读回为 `[]any`，不影响保留。绝对值超过 2^53 的整数读回为 `int64`、`uint64` 或 `json.Number`，数值不变；不超过的仍为 `float64`。宿主不要只按 `float64` 断言。会被 JavaScript 读取的标识仍应写成字符串，那里的数字会舍入。

自行拼装服务并包装 `services.TokenService` 的宿主，须转发可选接口 `services.SavedTokenClaimsFilter`；未转发时，刷新按上表的默认规则收窄，自定义的 `ClaimsService` 与下面的过渡开关在刷新时不起作用。

**userinfo 与内省**：两者都以令牌里的声明为准，因此随令牌收窄。userinfo 调用 `ProfileService.GetProfileData` 时，`ctx.Subject` 只保证有 `sub` 与令牌带有的认证声明。宿主应按 `sub` 回查用户库，再把声明交给 `ctx.AddRequestedClaims`，不要从 `ctx.Subject` 读 `email` 等资料；校验 access token 时的 `IsActive` 同理。`RequestedClaimTypes` 仍由令牌的身份 scope 推出。宿主加的 `sub` 必须就是令牌主体这一个字符串，否则答 500。

**过渡开关**：`ServerConfig.AllowUnscopedTokenClaims()` 让每个令牌带上登录用户的全部声明，不看授权了哪些 scope，也不调用 `ClaimsService`；查询用 `UnscopedTokenClaimsAllowed()`。它对整个服务端生效，默认关闭，须在 `Freeze()` 之前调用（之后调用会 panic），重复调用幂等；声明后 `Freeze` 记一条 WARN。刷新且未开启 `UpdateAccessTokenClaimsOnRefresh` 时，access token 只能带回保存的声明里已有的：升级前或开关打开期间签发的 refresh token 保存了全部声明；开关关闭期间签发的只保存了收窄后的声明，补不回其余声明，须让用户重新登录或开启 `UpdateAccessTokenClaimsOnRefresh`。它只供升级过渡：登记好所需的 `UserClaims` 后应去掉。

### CIBA 认证请求的提示

`POST /connect/ciba` 的请求用 `login_hint`、`login_hint_token`、`id_token_hint` 之一指明用户（OpenID Connect CIBA Core 1.0 §7.1）。

**个数**：三者须恰好给出一个，且只出现一次，否则答 400 `invalid_request`，不调用用户校验器。空值视为未给出，但重复出现的参数即使为空也会被拒。这条规则对自定义校验器同样生效，不带提示、由宿主自行确定用户的请求也会被拒。请求使用签名 request object 时，检查的是对象中的参数，表单里的同名参数照旧忽略。

**默认校验器**：没有调用 `SetBackchannelAuthenticationUserValidator` 时，只接受 `id_token_hint`：

| 提示 | 处理 |
|------|------|
| `id_token_hint` | 须是本服务端签给该 client 的 ID Token：签名、签发者、`aud` 都要相符，并有字符串类型的 `sub`。随后以该 `sub` 调用 `ProfileService.IsActive`，caller 为 `BackchannelAuthenticationValidation`。通过后请求的主体只含这个 `sub` |
| `login_hint`、`login_hint_token` | 答 `unknown_user_id`，要使用须注入自己的校验器 |

- 已过期的 ID Token 仍接受（CIBA Core §14），且不另设时长上限：换钥后旧公钥仍在发布时可用，撤下后答 `unknown_user_id`。长期不换钥就等于没有期限，需要上限的宿主须注入自己的校验器。
- 不检查登录会话是否仍在。
- 登出令牌、access token 等其他 JWT 不能作提示：头部 `typ` 须缺省或为 `JWT`，且不得带 `client_id` 声明。声明了 `AllowUnscopedTokenClaims()` 且用户自身带有 `client_id` 声明时，签发的 ID Token 也带有它，作提示会被拒；从用户声明中去掉 `client_id`，或注入自己的校验器即可。
- `sub` 是真实用户有两个前提：宿主没有改写令牌里的 `sub`（例如按 client 给出不同标识），否则须注入校验器还原；宿主没有用 `TokenTools` 签发 `aud` 为 client 的其他 JWT，这种 JWT 与 ID Token 无法区分，会被接受。

**错误**：

| 情况 | 答复 |
|------|------|
| 提示不被支持、无效，或用户停用 | 400 `unknown_user_id`，不区分原因；日志记一条 `Backchannel authentication hint refused`，client 要求 secret 时为 WARN，否则为 INFO（任何人都能以它的名义发请求），属性为 `clientId` 与 `reason`（`hint_type_not_supported`、`id_token_hint_not_valid`、`id_token_hint_without_subject`、`user_not_active`），不含提示 |
| 验证提示时 client store 或验证公钥来源故障 | 500 固定体 |

**自定义校验器**：实现 `validators.BackchannelAuthenticationUserValidator`，经 `SetBackchannelAuthenticationUserValidator` 注入。每次调用恰有一个提示。

- `UserCode` 是请求的 `user_code`（使用签名 request object 时取自对象），没有时为空。只有宿主知道用户的 user code，wicket 不检查，默认校验器也不检查。超过 `InputLengthRestrictions.UserCode` 的请求在调用校验器之前就答 400 `invalid_request`。
- 校验器检查 `UserCode` 时，才把 `BackchannelAuthentication.UserCodeParameterSupported`（默认 false）设为 true，让 discovery 宣告 `backchannel_user_code_parameter_supported`。设为 true 而没有注入校验器时，启动记一条 WARN。请对错误次数限流，wicket 不提供。
- `Client.BackchannelUserCodeParameter` 供校验器读取，wicket 不据此拒绝请求。静态 client 设了它而服务器没有宣告支持时，启动记一条 WARN；`user_code` 仍会交给校验器。
- 识别出用户时，把 `Subject` 设为带 `sub` 的主体，`sub` 用宿主自己的用户标识，按用户撤销与 `IsActive` 才认得出。用户是否停用由校验器自行检查，兑换时还会再查一次。
- 返回 nil 而不设 `Subject`，请求仍会保存，宿主须在批准时写入；届时仍没有，兑换答 `invalid_grant`。
- 返回的错误可以包装，client 只看到错误码：

| 返回 | 答复 |
|------|------|
| `wicket.BackchannelAuthenticationErrorsUnknownUserId` | 400 `unknown_user_id` |
| `wicket.BackchannelAuthenticationErrorsExpiredLoginHintToken` | 400 `expired_login_hint_token` |
| `wicket.BackchannelAuthenticationErrorsMissingUserCode` | 400 `missing_user_code` |
| `wicket.BackchannelAuthenticationErrorsInvalidUserCode` | 400 `invalid_user_code` |
| `wicket.TokenErrorsInvalidRequest` | 400 `invalid_request` |
| `validators.ErrUnavailable` 或 `wicket.AuthorizeErrorsServerError` | 500 固定体，记 ERROR；与上面的拒绝值一起包装时也是如此 |
| 其他错误 | 400 `invalid_request`，记 ERROR |

日志只含 `clientId`、错误的 Go 类型 `errorType` 与 `elapsedMs`，不含错误文本，因为文本里可能有提示。client 已离开、错误也是取消时，按等待时长记 INFO 或 WARN，见「[日志级别](#日志级别)」。

请求对象签名的 client 收到 500 后重试，须换新的 `jti` 重新签名。`login_hint` 的内容使查询报错时请答 `wicket.BackchannelAuthenticationErrorsUnknownUserId`，不要用 `ErrUnavailable`。

**过渡开关**：`ServerConfig.AllowLoginHintAsSubject()` 让默认校验器把 `login_hint` 原文当作 `sub`，除 `IsActive` 外不作验证；查询用 `LoginHintAsSubjectAllowed()`。默认关闭，须在 `Freeze()` 之前调用（之后调用会 panic），声明后 `Freeze` 记一条 WARN。

- 只适用于 `login_hint` 本来就是用户标识的宿主，供编写自己的校验器期间过渡。另外两种提示的处理不变；已注入校验器时不起作用。
- **风险**：打开后，如果 `IsActive` 会查用户库，已认证的 client 可以凭 200 与 `unknown_user_id` 的差别探测某个用户是否存在。

未注入校验器、CIBA 端点开启，而静态 client 中有允许 CIBA 的，`Freeze` 记一条 WARN，说明只接受 `id_token_hint`。标准没有定义声明所支持提示的 discovery 元数据，须由宿主告知 client。

### CIBA 令牌兑换

```
POST /connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:openid:params:grant-type:ciba
&auth_req_id=<auth_req_id>
&client_id=<client_id>
&client_secret=<secret>
```

- `auth_req_id` 一次性：请求被批准前兑换答 `authorization_pending` / `slow_down`，被拒答 `access_denied`，过期答 `expired_token`；批准后第一次兑换成功，此后在请求过期前再兑换答 400 `invalid_grant`（过期检查先于状态检查，过期后答 `expired_token`）。
- 兑换时检查用户：请求已批准、未过期且属于该 client 时，在校验资源与 scope 之前以请求保存的主体调用 `ProfileService.IsActive`，caller 为 `BackchannelAuthenticationValidation`（`wicket.ProfileIsActiveCallersBackchannelAuthenticationValidation`）。用户停用，或请求没有主体、主体没有字符串类型的 `sub`（此时不调用 `IsActive`），答 400 `invalid_grant`，不签发也不保存任何令牌。
  - 请求不被消耗：状态与版本都不变，过期前重新启用用户后，同一 `auth_req_id` 仍可兑换。要永久作废，由宿主[撤销该用户的授权](#按用户撤销授权)。
  - `IsActiveContext.IsActive` 的初值为 true，`IsActive` 也不能返回错误：宿主查询用户库失败时必须自己把它置为 false，否则等于放行。这对所有授权流程都成立。
  - 使用默认的 `BackchannelAuthenticationUserValidator` 时，`IsActive` 收到的是 `id_token_hint` 中验证过的 `sub`；仅在声明 `AllowLoginHintAsSubject()` 且以 `login_hint` 发起时，收到的才是提示原文。见「[CIBA 认证请求的提示](#ciba-认证请求的提示)」。
- 用户的授权被撤销后，请求已删除，轮询与兑换都答 `invalid_grant`。
- 先消费后签发：兑换时先把请求以 Consumed 状态写回 `BackchannelAuthenticationRequestStore`，再依次签发 access token、`id_token`（见下），最后创建并保存 refresh token。
  - 写回 Consumed 因 store 故障失败（非版本冲突，也非记录已删除）→ 500 固定体，不签发也不保存任何令牌，请求仍为 Approved，store 恢复后同一 `auth_req_id` 可再兑换一次。
  - 写回成功之后的签发失败（如签名凭据不可用）→ 500 固定体，不保存 refresh token，`auth_req_id` 已用掉，过期前重试答 `invalid_grant`（过期后答 `expired_token`），client 须重新发起 CIBA 请求。Reference access token 在此之前已入库的记录不回滚，其句柄从未交出。
  - 写回 Consumed 以校验时读到的记录版本做带守卫的写入（`UpdateBackchannelAuthenticationRequest` 的 `expectedVersion`）：同一已批准 `auth_req_id` 的多次并发兑换即使都已通过校验，也恰有一次成功签发；其余答 400 `invalid_grant`，不签发也不保存任何令牌。写回时记录已被删除（例如用户的授权在校验之后被撤销）同样答 400 `invalid_grant`，不重建记录。
- 轮询写回带守卫：请求仍为 pending 时，每次轮询把轮询时刻与节流间隔以读到的版本写回。写回与宿主的批准或拒绝（或另一次轮询）并发而冲突时，该轮询不再写入，重读一次记录并按最新状态作答（已批准则本次兑换签发令牌，已拒绝答 `access_denied`，仍为 pending 则按节流判定答 `slow_down` 或 `authorization_pending`），不会把批准或拒绝覆盖回 pending。写回时记录已被删除的，同样重读一次，答 `invalid_grant`，不重建记录。
- 宿主批准或拒绝，以及直接改存储时要遵守的规则，见「[CIBA 决定与 ping 通知](#ciba-决定与-ping-通知)」。
- 请求带 `resource` 时，保存的 `RequestedScopes` 不含只属于其他 API 资源的 scope。受理时只选中所指明的资源，含 `offline_access` 时也不选入未列出的非隔离资源。升级前保存的请求不改写。
- 首次兑换只面向 CIBA 请求指明的资源，之后的刷新见「[资源指示](#资源指示rfc-8707)」。
- `id_token` 仅在 CIBA 请求的 scope 含 `openid` 时签发（否则响应中没有 `id_token` 成员）：`iss` 为签发者，`aud` 为 client id，主体的声明取自随 CIBA 请求保存的主体（即 `BackchannelAuthenticationUserValidator` 给出的主体，或宿主在批准时传入的主体），与同一次兑换的 access token 一样按「[令牌里的用户声明](#令牌里的用户声明)」收窄：`sub`、`auth_time`、`acr`、`amr` 有就带，其他声明须由已授权的身份资源（access token 为 API 资源或 API scope）登记才带，由服务端写入的名称不取自主体；之后用 refresh token 换发时同样收窄；`at_hash` 按 `id_token` 的签名算法对返回的 access token 计算；不含 `nonce`（CIBA 请求没有 nonce）。
- refresh token 仅在请求含 `offline_access` 且 client 允许离线访问时签发。

### CIBA 决定与 ping 通知

用户作出决定后，宿主调用 `services.BackchannelAuthenticationDecisionService`。它写入决定，处理与轮询的版本冲突，并在写入成功后通知 ping 模式的 client。poll 模式也可以用它。

```go
decisions := root.NewBackchannelAuthenticationDecisionService() // 请求作用域里也能取得
err := decisions.Approve(ctx, requestID, subject, scopes)
err = decisions.Deny(ctx, requestID)
```

**`subject`**：批准者的主体，为 nil 时沿用受理时保存的主体。

- 默认用户校验器给出的主体只有 `sub`。ID Token 需要 `auth_time`、`acr`、`amr` 时，须传入本次认证的完整主体。
- 可以与受理时的用户不同，宿主须确认批准者就是提示所指的用户。
- `Approve` 不调用 `IsActive`：用户已停用时批准仍会成功并通知，client 兑换得 `invalid_grant`。
- 不要带入 `sid`。CIBA 请求不登记到会话，client 收不到该会话的登出通知。

**`scopes`**：用户同意的 scope，须明确写出。要全部同意时，传入记录中的 `RequestedScopes`。

- nil 或空、含请求中没有的 scope、请求含 `openid` 而批准中没有，都返回 `ErrBackchannelAuthenticationScopesInvalid`。
- 令牌只含批准的 scope。没有批准 `offline_access` 就不签发 refresh token。
- 只同意一部分、而请求带有 `resource` 时，库在同一次写入中收窄资源：

| 收窄之后 | 结果 |
|---|---|
| 至少一个资源还有已批准的 scope | 保留这些资源，去掉其余的 |
| 一个都不剩，批准的 scope 也不属于任何其他 API 资源 | 清空资源，令牌没有 API 受众 |
| 一个都不剩，批准的 scope 中有属于其他 API 资源的 | 返回 `ErrBackchannelAuthenticationScopesInvalid`，请求仍为 pending。改传别的 scope，或调用 `Deny` |

兑换或刷新时指明已去掉的资源，答 `invalid_target`。

**错误**（用 `errors.Is` 判断）。返回错误时都不发送通知；除存储错误的结果可能不明外，也都没有写入：

| 错误 | 含义 |
|---|---|
| `services.ErrBackchannelAuthenticationDecisionServiceClosed` | 容器已关闭，请求仍为 pending，可由其他副本处理 |
| `storage.ErrNotFound` | 请求不存在，可能已随用户的授权撤销，不得重新创建；或收窄资源时 client 已不存在或停用 |
| `services.ErrBackchannelAuthenticationRequestSettled` | 请求已批准、已拒绝或已兑换。并发的多个决定只有一个成功，其余得到此错误 |
| `services.ErrBackchannelAuthenticationRequestExpired` | 请求已过期 |
| `services.ErrBackchannelAuthenticationSubjectRequired` | 没有带字符串类型 `sub` 的主体 |
| `services.ErrBackchannelAuthenticationScopesInvalid` | 见上文 |
| 其他 | 存储失败，文本不含存储原文。与轮询连续冲突 8 次时可用 `storage.ErrVersionConflict` 判断 |

**已知行为：刷新可能顺带包含非隔离资源。** 批准了 `offline_access` 时，不带 `resource` 的刷新按已批准的 scope 选入非隔离资源。因此，已批准的 scope 同时属于某个没有请求的非隔离资源时，刷新得到的令牌也面向它，授权之后才给该资源登记这个 scope 也一样。它不会带来用户没有批准的 scope，首次兑换不受影响。不应顺带包含的资源，设 `RequireResourceGap=true`。

**启用 ping**：把 `"ping"` 加入 `WicketOptions.BackchannelAuthentication.AllowedDeliveryModes`，client 的 `BackchannelTokenDeliveryMode` 设为 `ping`，并登记 `ClientNotificationEndpoint`。受支持的方式只有 `poll` 与 `ping`，`push` 与其他值写进列表也不生效。以下请求答 400 `invalid_request`，不存储：

- client 的投递方式不在有效列表中；
- ping client 的 `ClientNotificationEndpoint` 不是绝对 https 地址。另记一条 WARN，只含 `clientId` 与原因；
- ping 请求的 `client_notification_token` 缺失、超过 1024 字符或不符合 RFC 6750 的 bearer 语法。使用签名 request object 时检查对象中的值。poll 请求不检查。标准还要求它有足够的随机性，服务端无法检查，须由 client 保证。

**通知**：

- 批准与拒绝各通知一次，过期不通知。client 收到通知时，令牌端点已能给出最终结果。ping client 也可以轮询，间隔与 `slow_down` 的规则和 poll 相同。
- `Approve` 与 `Deny` 写入后立即返回，通知在后台发送，不随调用方的 context 取消，不自动重试。
- 连接失败、超过 5 秒、3xx、4xx、5xx 都算失败，只记一条 ERROR `Backchannel authentication request notification failed`，含 `clientId` 与脱敏后的错误。决定不变，client 仍可轮询。
- 从不跟随重定向，对注入的 client 也一样；须登记最终地址。
- `SetBackchannelAuthenticationNotificationHttpClient` 注入 client，其 transport 原样使用。transport 须在请求的 context 结束时放弃，否则对应的 goroutine 会一直留着。
- 没有注入时，动态客户端注册的外呼地址过滤（见「动态客户端注册」中的 **外呼地址过滤**）生效后，默认 client 也拒绝非公网地址，并且不读 `HTTP_PROXY` 等环境代理。通知内网地址或只能经代理外呼的宿主，通知会失败，而批准照常成功，须留意上述 ERROR。这类宿主应注入自己的 client，出站限制由宿主负责；只放行个别内网地址时，在自己的拨号函数里放行它们，其余交给 `netguard.DialContext`。

**直接改存储**仍然有效：读出记录，复制，在副本上改 `Status`，以读到的 `Version` 调用 `UpdateBackchannelAuthenticationRequest`。库不拦截，也不补救写入的内容，宿主须自己做到：

- 得到 `storage.ErrVersionConflict` 时重读：仍为 pending 则以新版本重写，否则视为已处理。轮询也会推进版本。
- 得到 `storage.ErrNotFound` 时视为请求已不存在，不得重新创建。
- 只改状态等于全部同意。收窄时，`RequestedScopes` 与 `RequestedResourceGaps` 都只能是原值的子集，不得加入原来没有的值。
- `RequestedResourceGaps` 只留仍有已批准 scope 的资源。留下没有 scope 的资源，兑换一直答 `invalid_target`，client 须重新发起。
- 为 ping client 发送通知，用法见下。

> **警告**：空的资源列表在兑换时表示不限定资源。资源全部失去 scope 而批准的 scope 中有属于其他 API 资源的，不得写入空列表，应拒绝该请求；剩下的 scope 都不属于任何 API 资源时才可以清空。

**自行发送通知**：以下情形由宿主调用 `services.BackchannelAuthenticationNotificationService` 的 `Notify`：直接改了存储；`Approve` 或 `Deny` 因存储超时等返回错误，重试得到 `ErrBackchannelAuthenticationRequestSettled`；进程在写入之后、发送之前崩溃。`Notify` 不检查请求的状态，须先读记录：

```go
request, err := requests.FindBackchannelAuthenticationRequest(ctx, requestID)
if err != nil {
	return err
}
if !request.ExpirationTime.IsZero() && request.ExpirationTime.Before(time.Now()) {
	return nil // 已过期：client 从 expires_in 得知
}
switch request.Status {
case models.BackchannelAuthenticationRequestStatusApproved,
	models.BackchannelAuthenticationRequestStatusDenied:
	return notifications.Notify(ctx, request)
}
return nil // 仍为 pending，或已兑换
```

`Notify` 对非 ping 请求返回 nil，不发送；令牌或地址不合格时返回错误，不发送；每次最多 5 秒。

**启动警告**：CIBA 端点开启时，`Freeze` 在以下情形各记一条 WARN：没有有效的投递方式；列表含不支持的值；ping 有效而静态的 ping client 没有绝对 https 地址；ping 有效而宿主没有声明 client 会得到通知。确认所有决定都经决定服务写入，或写入后都调用了 `Notify`，再在 `Freeze()` 之前调用 `ServerConfig.DeclareBackchannelAuthenticationDecisionsNotified()`，最后一条就不再出现。声明不改变运行行为，查询用 `BackchannelAuthenticationDecisionsNotified()`。

**关停**：先停 HTTP 服务，再调用 `Root.Close`，并等它返回后再退出进程。

- `Root.Close` 等待已开始的决定与通知，最多 5 秒，之后才关闭宿主注入的存储。等待期间这些存储都可用，多个存储共用一个连接池时也一样。到时未完成的取消，并记一条只含数量的 WARN；取消若打断了存储写入，结果不明，按上文「自行发送通知」处理。
- 关闭开始之后的决定返回 `ErrBackchannelAuthenticationDecisionServiceClosed`。
- 5 秒只是这一项的上限。各单例依次关闭，总时长是各项之和，例如自动密钥管理也可能等待，宿主的存储适配器另有耗时。
- 并发的第二次 `Root.Close` 不等待，立即返回 nil。
- `Root.Close` 不关闭经 `SetProfileProvider`、`SetResourceOwnerValidator`、`SetBackchannelAuthenticationUserValidator`、`SetAuthorizationParametersMessageStore`（及其 `Provider` 形式）注入的实例，请求结束时也不关闭。它们归宿主所有，须在 `Root.Close` 返回之后由宿主关闭。`SetProfileProvider` 与 `SetAuthorizationParametersMessageStoreProvider` 的函数每个请求可能调用多次，应返回同一个共享实例，或返回不持有需释放资源的实例；每次返回的新实例没有人关闭。

### 令牌撤销（Revocation Endpoint，RFC 7009）

```
POST /connect/revocation
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <base64(client_id:client_secret)>

token=<refresh_token_or_reference_access_token>
&token_type_hint=refresh_token
```

- `EnableTokenRevocationEndpoint=false` 时，端点对任何请求都返回 404，discovery 不宣告 `revocation_endpoint`（generator 不写入该键，宿主以同名自定义条目写入的值同样被撤下，见上文"Discovery 文档结构"一节"按装配事实过滤"的说明）。默认为 `true`。以下各条均以开关打开为前提。
- 只接受 `POST`（其他方法 405）与 `application/x-www-form-urlencoded` 请求体（其他内容类型 415）。参数只从请求体读取，查询串中的 `token` 不生效。
- 客户端认证与令牌端点相同：经 DI 注册的 secret parser 解析凭据（默认含 `client_secret_basic`、`client_secret_post`），不要求密钥的公共客户端（`RequireClientSecret=false`）只凭 `client_id` 即可撤销自己的令牌。认证先于参数校验执行。认证基础设施不可用 → 500 固定体（不看 `Authorization` 头，见本节末条）；除此之外，认证失败一律返回 `{"error":"invalid_client"}`（`application/json`，带 `Cache-Control: no-store` 等禁止缓存的头；与令牌端点不同，解析不出 client 也答 `invalid_client`，令牌端点对此答 400 `invalid_request`）：请求带 `Authorization` 头时为 **401**，并带 `WWW-Authenticate`（Basic 方案或无法识别的方案为 `Basic realm="wicket"`，其他方案回写方案名）；未带该头（凭据在请求体或缺失）时为 **400**。例外：请求体无法按表单解析时，在认证之前即返回 400 `invalid_request`。
- 撤销端点的其他 400 错误响应（表单解析失败、`token` 缺失、请求体为空、校验失败、`unsupported_token_type`）均为 `application/json`，带 `Cache-Control: no-store` 等禁止缓存的头。
- 认证通过后 `token` 缺失：400 `invalid_request`。请求体为空时，只有凭据放在 `Authorization` 头中才返回 400 `invalid_request`；未带该头时请求体中没有凭据，按上一条返回 400 `invalid_client`。
- `token_type_hint` 只接受 `access_token`、`refresh_token`，其他值返回 400 `unsupported_token_type`。这是对 RFC 7009 §2.2 的已知偏离（该节规定服务端忽略无效的 hint 值），为与现有请求校验器保持兼容而保留。`unsupported_token_type` 还有第二个来源：JWT 形态的令牌，见下条。
- 撤销 refresh token 时，同一用户、同一客户端的 reference access token 一并失效，用户取令牌的第一个 `sub` 声明，因此带多个 `sub` 的令牌也包括在内；撤销 reference access token 后，内省返回 `active=false`。reference access token 指配置了 `AccessTokenType=Reference` 的 client 取得的句柄（见上文"令牌响应"），以及宿主自行写入 store 的令牌；默认形态的 client 取得的是 JWT。JWT access token 无服务端状态，不能撤销：提交 JWT 形态的令牌返回 400 `unsupported_token_type`，不改动任何令牌 store，该令牌在过期前仍然有效。判定方式：令牌字符串含 `.` 即视为 JWT 形态，与 access token 校验区分 JWT 与 reference 句柄的规则相同；不验证签名。例外是含 `.` 的 refresh 句柄（宿主自行写入或迁移来的句柄，令牌端点照常可兑换）：`token_type_hint` 为 `refresh_token` 或缺省时，端点先按该字符串查 refresh token store，查到且属于请求 client 即按 refresh token 撤销（连带同一用户、同一客户端的 reference access token），返回 200；未查到、属于其他客户端，或 hint 为 `access_token`（此时不查 store），仍按 JWT 形态返回 400，不改动任何令牌 store，其他客户端的含 `.` 句柄与不存在的含 `.` 字符串得到相同的回答。refresh token store 查找故障按基础设施错误处理（见下文），不答 400。除上述属于请求 client 的含 `.` refresh 句柄（store 中仍存在的，包括已过期的）外，其他客户端的、已过期的、伪造的含 `.` 字符串同样得到 400。对无效、伪造、过期的含 `.` 字符串返回 400，是对 RFC 7009 §2.2 的已知偏离（该节规定客户端提交无效令牌时返回 200），范围仅限含 `.` 的字符串。已知限制：宿主自行写入 store 的 reference 句柄若含 `.`，无论 hint 为何都得到 400（含 `.` 时只查 refresh token store），无法经此端点撤销；含 `.` 的 refresh 句柄以 `token_type_hint=access_token` 提交时同样得到 400。默认装配生成的句柄不含 `.`，不受影响。
- 以下查找规则只适用于不含 `.` 的令牌。不带 `token_type_hint` 时，先按 reference access token 查找，未找到再按 refresh token 查找。带 hint 时先在 hint 所指类型中查找，未找到再查另一类型（RFC 7009 §2.1）：hint 与令牌实际类型不符时令牌照样被撤销，撤销 refresh token 同样连带 reference access token。在 hint 所指类型中查到其他客户端的令牌即停止查找，不撤销。
- 成功响应为 200、空响应体，带 `Cache-Control: no-store` 等禁止缓存的头。不含 `.` 的未知令牌、已撤销令牌、属于其他客户端的令牌同样返回 200；属于其他客户端的令牌静默不撤销。
- 请求校验与撤销阶段的存储故障等基础设施错误不按协议错误处理，由中间件统一写出。客户端认证基础设施不可用（读取客户端存储失败，或 `private_key_jwt` 断言 `jti` 重放登记失败）时，由端点直接写出 500 固定体，不经中间件（`text/plain; charset=utf-8`，响应体 `Internal Server Error` 且末尾带换行，带 `Cache-Control: no-store`），不看 `Authorization` 头，不带 `WWW-Authenticate`；client 不存在、已停用或配置校验失败（被拒 client）仍按认证失败答 `invalid_client`。

### JWT 形式的内省响应（RFC 9701）

资源服务器可要求 introspection 端点以签名 JWT 返回内省结果，以便转发给第三方或事后校验来源。

- **请求**：在 `Accept` 请求头中列出 `application/token-introspection+jwt`（`wicket.MediaTypesTokenIntrospectionJwt`）。判定按逗号拆分媒体范围，去掉参数后不区分大小写比较；该项 `q` 为 0（或无法解析）时不算请求，缺省视为 1。`*/*`、`application/*` 等通配不触发 JWT。其他请求（包括无 `Accept`）一律返回与此前完全相同的 JSON。
- **响应**：200，`Content-Type: application/token-introspection+jwt`，`Cache-Control`/`Pragma` 与 JSON 内省响应相同，body 为紧凑序列化 JWT（无末尾换行）。JOSE 头 `typ` 为 `token-introspection+jwt`（`wicket.JwtTypesTokenIntrospection`），`alg` 为签名凭据的算法，凭据有 key id 时带 `kid`。载荷顶层恰好四个 claim：`iss`（当前 issuer）、`aud`（已认证 API 的名称，字符串）、`iat`（签发时刻，Unix 秒）与 `token_introspection`（`wicket.ClaimTypesTokenIntrospection`，即 JSON 形态的内省对象，原样；非活跃 token 为 `{"active":false}`，因受众被拒绝的令牌相同，见[资源指示（RFC 8707）](#资源指示rfc-8707)）。顶层不放 `sub`、`exp`、`jti` 等其他 claim。它的 `aud` 是 API 名称，因此资源服务器必须检查 `typ`，不能把它当访问令牌；`auth/jwt` 默认拒绝这个类型。
- **签名来源**：`KeyMaterialService.GetSigningCredentials(ctx, nil)`，即 KeyManagement 的统一选择规则，不按 API 的 `AllowedAccessTokenSigningAlgorithms` 限定。签名可用 discovery `jwks_uri` 公布的 JWKS 验证。取不到凭据或签名失败时请求以错误结束（中间件既有 5xx），不回退到 JSON；查询受众中的资源失败时同样如此。
- **错误路径**：开关关闭（404）、非 POST（405）、非表单（415）、表单解析失败（400）、API 认证失败（401）、认证不可用（500 固定体）、请求校验失败（400）的响应与不请求 JWT 时完全相同，不看 `Accept`。API 认证失败一律为 **401** `{"error":"invalid_client"}`（`application/json`，不含 `error_description`），带 `Cache-Control: no-store` 等禁止缓存的头与 `WWW-Authenticate`：带 `Authorization` 头时按撤销节的规则（Basic 方案或无法识别的方案为 `Basic realm="wicket"`，其他方案回写方案名），未带该头时为 `Basic realm="wicket"`（RFC 7662 §2.1 要求保护该端点，RFC 9110 §15.5.2 要求 401 带挑战）。
- **宣告**：discovery 与授权服务器元数据文档宣告 `introspection_signing_alg_values_supported`，条件见下文「按装配事实过滤」。
- **装配**：组合根总是为 introspection handler 注入签名依赖（`(*handlers.IntrospectionHandler).ServeSignedResponses`），并为 discovery handler 声明签名内省（`(*handlers.DiscoveryHandler).ServeSignedIntrospection`），无新增开关。以 `handlers.NewIntrospectionHandler` / `NewIntrospectionHandlerWithOptions` 直接构造且未调用 `ServeSignedResponses` 的 handler 对任何请求都返回 JSON（RFC 9701 允许不支持的服务器这样做）。
- **不支持**：JWT 内省响应的加密（`introspection_encrypted_response_alg` / `_enc`）与资源服务器自选签名算法（`introspection_signed_response_alg`）。

### 设备授权（Device Authorization Endpoint，RFC 8628）

```
POST /connect/deviceauthorization
Content-Type: application/x-www-form-urlencoded

client_id=<client_id>
&client_secret=<secret>
&scope=openid%20api1%20offline_access
```

- `EnableDeviceAuthorizationEndpoint=false` 时，端点对任何请求都返回 404，discovery 不宣告 `device_authorization_endpoint`，`grant_types_supported` 也不含 `device_code`。默认为 `true`。关闭开关前已签发的 device code 在过期前仍可在令牌端点兑换，前提是令牌端点的开关（`EnableTokenEndpoint`）打开；令牌端点关闭时无处兑换。
- 只接受 `POST`（其他方法 405）与 `application/x-www-form-urlencoded` 请求体（其他内容类型 415）。参数只从请求体读取，查询串不生效；请求体无法按表单解析时返回 400 `invalid_request`。
- 客户端认证与令牌端点相同：经 DI 注册的 secret parser 解析凭据（默认含 `client_secret_basic`、`client_secret_post`），不要求密钥的公共客户端（`RequireClientSecret=false`）只需在请求体中带 `client_id`。认证失败返回 `{"error":"invalid_client"}`（带 `Cache-Control: no-store` 等禁止缓存的头）：请求带 `Authorization` 头时为 **401** 并带 `WWW-Authenticate`，否则为 **400**，与撤销端点一致；与令牌端点不同，解析不出 client 也答 `invalid_client`，令牌端点对此答 400 `invalid_request`。
- 客户端不允许 device_code 授权类型时返回 400 `unauthorized_client`；scope 无效、身份 scope 缺少 `openid`，或未传 `scope` 且客户端没有 `AllowedScopes` 时返回 400 `invalid_scope`；`scope` 超长返回 400 `invalid_request`。这些错误的响应体只含 `error`，`Content-Type: application/json`，并带禁止缓存的头。未传 `scope` 时默认取客户端全部 `AllowedScopes`（`AllowOfflineAccess=true` 时追加 `offline_access`）。
- 成功响应为 200、`application/json`、禁止缓存：

```json
{
  "device_code": "<opaque_handle>",
  "user_code": "<9 位数字>",
  "verification_uri": "https://<server>/device",
  "verification_uri_complete": "https://<server>/device?userCode=<user_code>",
  "expires_in": 300,
  "interval": 5
}
```

  `expires_in` 取客户端的 `DeviceCodeLifetime`。`interval` 取客户端的 `PollingInterval`（设置即原样采用，含 0），未设时取 `DeviceFlow.Interval`（默认 5），与令牌端点节流判定所用的间隔一致。`verification_uri` 取 `UserInteraction.DeviceVerificationUrl`（相对路径时拼上服务器 base URL）；`verification_uri_complete` 在 `verification_uri` 已有的查询参数上设置 `<参数名>=<user_code>`（参数名取 `DeviceVerificationUserCodeParameter`）：已有参数保留，只出现一个 `?`（`/device?tenant=a` 得到 `…/device?tenant=a&userCode=…`）；查询串按 `url.Values.Encode` 重新编码并按键排序，参数名与 user code 经 URL 查询编码；同名参数被覆盖；fragment 保留在查询串之后（`/device#top` 得到 `/device?userCode=…#top`）。`verification_uri` 无法解析或已有查询串无法解析（畸形转义如 `?a=%zz`，或 Go 拒绝的 `;` 分隔符如 `?a=1;b=2`）时回退为直接拼接（参数名与 user code 各自 `url.QueryEscape`），不报错：`verification_uri` 第一个 `#` 之前的部分已含 `?` 时，在该部分末尾以 `&` 追加 `<参数名>=<user_code>`，fragment 接回其后（`/device?a=1;b=2` 得到 `/device?a=1;b=2&userCode=…`，`/device?a=%zz#top` 得到 `/device?a=%zz&userCode=…#top`），只出现一个 `?`，原查询串逐字节保留，同名参数不覆盖（会重复出现）；不含 `?`（URI 无法解析且无查询串）时，在该部分末尾以 `?` 追加 `<参数名>=<user_code>`，fragment 同样原样接回其后（`…/%zz#top` 得到 `…/%zz?userCode=…#top`）。参数名为空白时不输出 `verification_uri_complete`。
- user code 默认为 9 位数字（`[100000000, 999999999]`），由 `crypto/rand` 生成。生成后按 user code 查询 store 判断是否已被占用：store 返回 `storage.ErrNotFound` 或空记录时采用；已被占用则重新生成，达到生成器的重试上限仍未得到可用 user code 时请求失败；查询时的其他存储错误按基础设施错误（包装后）上抛，不再重试，也不写入 device code。
- 宿主可经 `ServerConfig.SetUserCodeGenerators` 注入自己的生成器。类型取 `Client.UserCodeType`，为空时取 `DeviceFlow.DefaultUserCodeType`，由 `GetUserCodeType` 与之相等的第一个生成器生成；没有匹配时用内建的 9 位数字生成器。
- 宿主自定义 `services.UserCodeGenerator` 时，`Generate` 须使用密码学安全随机源（CSPRNG，如 `crypto/rand`），且码空间的熵须足以使 user code 在其有效期内无法被实际猜中（RFC 8628 §5.1、§6.1）；必要时同时配合较短的 `DeviceCodeLifetime`，并由宿主在验证页自行限制尝试次数（wicket 不提供）。
- 设备随后在令牌端点轮询：

```
POST /connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:device_code
&device_code=<device_code>
&client_id=<client_id>
&client_secret=<secret>
```

  用户尚未处理时返回 400 `authorization_pending`；同一 device_code 在轮询间隔内再次轮询返回 `slow_down`（间隔取客户端的 `PollingInterval`，未设时取 `DeviceFlow.Interval`）；用户拒绝后记录不会立即删除，在过期前每次轮询都返回 `access_denied`；过期后返回 `expired_token`；未知或属于其他客户端的 device_code 返回 `invalid_grant`。用户批准后返回令牌，`scope` 为用户批准的 scope；批准范围含 `offline_access` 时同时签发 refresh token，用它刷新得到的 scope 不超出批准范围。兑换成功后记录即删除，再次兑换返回 `invalid_grant`。令牌端点先判定轮询间隔，再判定过期与拒绝：在间隔内再次轮询已过期或已拒绝的 device code 时，返回 `slow_down` 而不是 `expired_token` 或 `access_denied`。
- 请求校验与生成阶段的存储故障等基础设施错误不按协议错误处理，由中间件统一写出。

#### 宿主验证页面：`services.DeviceFlowInteractionService`

wicket 不带验证页面。宿主在自己的验证页面（默认路径 `/device`，查询参数 `userCode` 携带 user code）中，从请求作用域解析交互服务，方式与 `services.InteractionService` 相同：

```go
interaction := godi.GetRequired[services.DeviceFlowInteractionService](hosting.ScopeFrom(r.Context()))

authz, err := interaction.GetAuthorizationContext(ctx, userCode)
// authz.ClientId / ClientName / RequestedScopes / IsOpenIdRequest / Expiration

err = interaction.Approve(ctx, userCode, user, sessionId, []string{"openid", "api1"})
// 或
err = interaction.Deny(ctx, userCode)
```

- 三个方法按以下顺序判定，先命中者返回：store 读取失败（包装后返回）→ `ErrDeviceFlowUserCodeNotFound`（user code 不存在，或其客户端已不存在、已停用）→ `ErrDeviceFlowUserCodeExpired` → `ErrDeviceFlowUserCodeAlreadyHandled`（每个 user code 只能批准或拒绝一次）。`Approve` 与 `Deny` 以读到的记录版本做带守卫的写入（`DeviceFlowStore.UpdateByUserCode` 的 `expectedVersion`）：同一 user code 上并发的多次决定即使都已通过上述判定，也只有一次写入成功，并发决定中落败的一方同样得 `ErrDeviceFlowUserCodeAlreadyHandled`（哨兵本身，不包装）。
- `Approve` 另返回 `ErrDeviceFlowInvalidApproval`：主体为 nil 或没有 `sub`；scope 为空；含有未请求的 scope；OpenID Connect 请求的批准范围不含 `openid`。批准范围去重后写入，并同时作为该授权的请求范围，因此 refresh token 不会放宽回原请求。
- 传入的主体应为已认证用户：`sub` 必需，建议同时带 `auth_time`、`idp`、`amr`。直接传入当前会话的主体时，其中可能没有 `auth_time` 与 `idp`，见「[登录票据的声明](#登录票据的声明)」。主体的声明按「[令牌里的用户声明](#令牌里的用户声明)」进入 access token 与 id_token：`auth_time`、`amr` 直接带上，`idp` 须由已批准的资源登记才进令牌。`sessionId` 可以为空。
- 开启 server-side sessions（`ServerSideSessions.Enabled`）且 `sessionId` 非空时，`Approve` 在写入设备码之前先读取该会话，并把设备客户端记入会话的客户端列表（`session.Store.AddClientID`，去重），因此 end-session 收集的客户端与 back-channel logout 都会包含它，设备换出的 id_token 带 `sid`。会话不存在、已过期（按服务时钟判定）或会话主体与批准主体的 `sub` 不符时，丢弃会话标识（设备码记录写空串，id_token 不带 `sid`，登出时不通知该设备客户端），记一条 Warn 日志（带 `clientId` 与 `sessionIdPrefix`，即会话标识的前 6 个字符），批准照常完成（DW-612）。会话存储读写失败（`session.ErrSessionNotFound` 之外的错误）时返回错误，不写设备码；错误文本只点名操作与存储错误的 Go 类型：读失败为 `approve device authorization: get session: <类型>`，写失败为 `approve device authorization: record client in session: <类型>`，不含存储错误原文（原文可能复述会话标识），仍可经 `errors.Is` / `errors.As` 解包到存储原错误（DW-608/610）。未开启 server-side sessions 时 `sessionId` 原样写入，不访问会话存储。
- wicket 不对 user code 的尝试次数限速（RFC 8628 §5.1）：交互服务对每次查询都如实作答，防暴力猜测的限速由宿主验证页面负责。
- 不提供"记住同意"：交互服务不读写同意存储，每次设备授权都须用户在页面上明确批准。按 RFC 8628 §5.4，页面应告知用户正在授权一台设备，并显示 `ClientName` 等设备相关信息。
- 写入失败（含 store 报告记录不存在）以包装后的错误返回，不映射为上述哨兵错误；版本冲突（`storage.ErrVersionConflict`）除外，按上文答 `ErrDeviceFlowUserCodeAlreadyHandled`。
- 令牌端点兑换 device code 时以 `DeviceFlowStore.TakeByDeviceCode` 原子取出记录（连同 user code）：同一 device code 的并发兑换恰一个成功，其余答 `invalid_grant`。

#### 已知限制

- 落败的 `Approve` 不回滚会话记录：`Approve` 在写入设备码之前已把设备客户端记入批准所用的会话，若随后在带版本守卫的写入中输给并发决定（返回 `ErrDeviceFlowUserCodeAlreadyHandled`），该会话（可能属于与胜者不同的主体）的客户端列表仍含该设备客户端，其 end-session 与 back-channel logout 也会通知该设备客户端。

### Back-Channel Logout 发送（OIDC Back-Channel Logout 1.0）

**启用条件**：`ServerSideSessions.Enabled=true` 且 `Endpoints.EnableCheckSessionEndpoint=true`（后者默认开启）。只有这时 wicket 才跨请求记住会话与其登录过的客户端，ID Token 才带 `sid`。条件不满足时 discovery 不宣告，服务也不发送任何通知。

**宿主要求**：
- 登录时以缺省登录方案（`scheme` 等于 `GetDefaultSignInScheme()`，或 `scheme` 为空且 `GetDefaultSignInScheme()` 可解析到方案）调用 `auth.Service.SignIn`：先核对并补齐主体（没有 `sub` 返回 `server.ErrSignInWithoutSubject`，`auth_time` 无效返回 `server.ErrSignInAuthenticationTime`，此时都不写 cookie，见「[登录票据的声明](#登录票据的声明)」）；内层 `SignIn` 成功后，wicket 自动经 `services.UserSession.CreateSessionId` 建立会话并写会话 cookie；建立失败时 `SignIn` 返回 `sign-in: create session: …` 包装的错误（认证 cookie 此时已写入响应，如何呈现失败由宿主决定）；会话存储失败时其文本只含存储错误的 Go 类型（如以 `errors.New` 构造的存储错误为 `sign-in: create session: create session: *errors.errorString`），不含存储错误原文，可经 `errors.Is`/`errors.As` 解包（DW-606）。对其他方案（如外部登录的临时方案）的 `SignIn` 不建立会话；`scheme` 为空且 `GetDefaultSignInScheme()` 为 nil 时也不建立：标准内层服务在未配置缺省方案、配置名仅由动态 provider 提供或动态查询失败时返回 nil 但未登录；配置名确定未注册时则返回错误（DW-547），该错误原样返回；未开启 server-side sessions 时也不建立。宿主仍可自行调用 `CreateSessionId`：同一请求内对同一 subject 重复调用返回同一会话 id，不再读写会话存储、不再写 cookie，因此只有一份会话（换成另一 subject 则新建会话；`RemoveSessionIdCookie` 后再调用也新建）。同一 subject 在同一浏览器重新登录沿用未过期的原会话，`sid` 不变，此前登录的 RP 登出时照常收到通知；续期会话记录失败时登录返回错误（见「[同一主体重新登录沿用会话](#同一主体重新登录沿用会话)」）。之后的请求中，wicket 按会话 cookie 从会话存储恢复会话，但只在当前请求的已认证主体（缺省认证方案）与会话记录的 subject 相同时才采用；没有已认证主体的请求按无会话处理并保留会话 cookie，主体不同或记录缺失、过期时按无会话处理并清除会话 cookie（撤销开关开启时过期会话的处理见「[同一主体重新登录沿用会话](#同一主体重新登录沿用会话)」）。
- 对缺省登出方案（`scheme` 为空或等于 `GetDefaultSignOutScheme()`）调用 `SignOut` 会同时清除会话 cookie；对其他方案（如外部登录的临时方案）的 `SignOut` 不影响会话。登出须经这条路径（或自行调用 `RemoveSessionIdCookie`）：只清认证 cookie 而留下会话 cookie 的宿主，同一用户下次登录会沿用已登出的会话，RP 再次得到同一个 `sid`。
- 宿主登出页经 `InteractionService.GetLogoutContext` 取得 `SignOutIFrameUrl`，在登出之后渲染为 iframe，见下文[「宿主登出页」](#宿主登出页)。
- 经 `ServerConfig.SetBackChannelLogoutHttpClient` 注入的 HTTP client 不必自设超时：每次投递以 5 秒为上界（client 自身超时更短时以其为准），响应体总会被有界排空并关闭。未注入时使用缺省 client：5 秒超时，不跟随重定向（避免 logout token 被转发到预注册地址之外）。注入的 client 同样不跟随重定向：wicket 在构造时浅拷贝该 client（保留 Transport、Timeout、Jar 等字段），并把拷贝的 `CheckRedirect` 设为返回 `http.ErrUseLastResponse`，因此 3xx（含 307 / 308）一律按投递失败处理，表单（含 logout token）不会被重发到预注册地址之外；宿主自设的 `CheckRedirect` 被忽略（不再调用），宿主的 client 对象本身不被修改。

**触发点**：浏览器加载 `/connect/endsession/callback?endSessionId=…`（即上述 iframe）且回调校验通过时，按同一句柄读取登出上下文，先撤销在线 refresh token（如已开启），再输出 front-channel 页面并立即送出，最后投递。页面写不出去时照样投递。校验失败（400）不投递。上下文写入超过 300 秒后（按注入的 `SystemClock` 判定）再加载回调不再投递。

**投递前核对**：上下文须指向会话存储中存在且未过期的会话；上下文若带 subject，须与会话记录一致；只通知同时出现在上下文与会话记录中的客户端。不满足时整轮不发送，记 Warn；会话存储读取失败时同样整轮不发送，Warn 只记存储错误的 Go 类型（`errorType`），不含其原文。

**front-channel 通知地址**：回调页的 front-channel iframe 地址（`LogoutNotificationService.GetFrontChannelLogoutNotificationsUrls`）同样只按核对后的上下文生成，与 back-channel 执行同一会话核对（同一函数、同一规则），两者各自读取会话存储；back-channel 投递另需 check-session 端点开启并受上下文 300 秒时限约束，因此两者通知的客户端可能不同；`sid` 取上下文的会话标识。未开启 server-side sessions 时不生成任何地址。核对失败或会话存储读取失败时返回空列表、不报错，记 Warn（前缀 `front-channel logout:`），回调页照常 200 渲染（不含 front-channel iframe）；上下文不含任何客户端时回调仍返回 400。

**logout token**：
- JOSE 头 `typ=logout+jwt`，用当前签名凭证签名，算法规则同该客户端的 ID Token（`AllowedIdentityTokenSigningAlgorithms`）。
- claims 只含 `iss`（当前 issuer；登出上下文中携带的 issuer 不被采用）、`aud`（client_id，序列化为单元素数组，RFC 7519 下与字符串等价）、`iat`、`nbf`、`exp`（`iat`+120 秒）、`jti`（每个 token 新生成）、`events`（`{"http://schemas.openid.net/event/backchannel-logout":{}}`）、`sid`（会话标识）与 `sub`（会话记录的 subject）；不含 `nonce`。
- 跳过并记 Warn 的情形：`BackChannelLogoutUri` 不是绝对 http(s) URI 或含 fragment；`sub` 与 `sid` 都没有；客户端要求 `BackChannelLogoutSessionRequired` 但没有 `sid`；签发前再次查询时客户端已停用或查不到；签发失败。已停用或不存在的客户端通常在生成通知列表时就被排除，这一步不记日志。

**发送**：对每个客户端以 `application/x-www-form-urlencoded` POST `logout_token=…`，并发进行，回调最多等待 5 秒；不重发。200 与 204 视为成功（§2.8），只记 Debug；其他状态码（含 3xx）、连接错误与超时记 Warn（`back-channel logout: delivery failed`，带 client_id 与错误，状态码在错误中），每次失败恰好记这一条，HTTP client 自身不再另记日志。单个 RP 失败不影响其他 RP，也不影响回调页面。到 5 秒等待上界时仍未结束的投递在后台继续，直至其自身的 5 秒上界，并记 Warn `back-channel logout: delivery still running at the wait bound`（带未结束的 client_ids）。日志不含 logout token。

投递期间页面已经到达浏览器，各 RP 的 front-channel iframe 随即加载。响应要到投递结束才完整，所以回调 iframe 的 `load` 事件仍在投递之后触发。以下情形页面会晚到，与投递一起结束：

- 外层中间件的 `ResponseWriter` 不支持 Flush，`http.TimeoutHandler` 就是一例。包装 `ResponseWriter` 的中间件应实现 `Unwrap() http.ResponseWriter`；自己缓冲正文或响应头的，还应实现 `Flush`，把缓冲的内容一并送出。
- 反向代理缓冲响应。请对 `/connect/endsession/callback` 关闭缓冲。

用代码请求回调地址时，把响应正文读到结尾，才能知道投递已经结束。`http.Server.WriteTimeout` 应明显大于 5 秒，例如 10 秒，否则响应会被截断，`load` 事件可能不触发。

**ID Token `sid`**：会话内签发的 ID Token 带 `sid`，与 logout token 的 `sid` 相同，匿名请求不带。

**已知限制**：
- 投递依赖宿主渲染回调 iframe 且浏览器加载它；宿主不渲染或浏览器未加载时不发送。需要不依赖浏览器的投递时，宿主可在自己的登出请求中直接调用服务，见下文[「宿主绕过 end-session 时触发 back-channel logout」](#宿主绕过-end-session-时触发-back-channel-logout)。
- 回调地址在上下文写入后 300 秒内重复加载会重复投递（每次 `jti` 不同）。
- 不经 `/connect/endsession`、由宿主直接清除 cookie 的登出不产生登出上下文，wicket 不会自行发送；宿主须自行构造上下文并调用服务，见下文[「宿主绕过 end-session 时触发 back-channel logout」](#宿主绕过-end-session-时触发-back-channel-logout)。
- server-side session 过期或被管理面删除时不发送。
- 未开启[数据保护](#数据保护aead默认关闭)时，登出上下文句柄只经编码，不具加密与完整性保护；投递前的会话核对只能挡住指向未知会话的伪造，知道某个会话 `sid` 的一方（如该会话的 RP）可以伪造上下文，让该会话的所有 RP 收到登出通知。
- 不对 `BackChannelLogoutUri` 做内网地址过滤。
- 宿主登录既不经缺省登录方案的 `auth.Service.SignIn`、也不调用 `CreateSessionId` 时不建立会话，也就不会投递。

#### 宿主登出页

`GetLogoutContext` 只在同时满足以下条件时让 `ShowSignoutPrompt()` 返回 false：请求带有已登录用户；登出请求点名的是这个用户和这个会话，`id_token_hint` 也是在这个会话里签发的；客户端仍有效；数据保护已开启；登出请求发出不超过 15 分钟。其他情形一律要求用户确认，此时 `ClientId` 为空，`ClientName` 在客户端核对通过时仍有值。

比对会话须同时开启服务端会话（`ServerSideSessions.Enabled`）与检查会话端点（`Endpoints.EnableCheckSessionEndpoint`）。任一项没有开启时，ID Token 不带 `sid`，只比对用户：该用户以前的 ID Token 仍可免确认登出。

`PostLogoutRedirectUri` 每次读取时都按客户端登记重新核对，核对不了就为空。

同时带 `client_id` 与 `id_token_hint` 时，两者必须指同一个 client，否则按无效请求处理：用户仍到登出页，但要确认，也不跳回。只带 `client_id` 时不会跳转到 `post_logout_redirect_uri`：要跳转必须带 `id_token_hint`。

`SignOutIFrameUrl` 取自当前会话，没有 `logoutId` 时也可能有值。只在登出之后渲染它：加载它就会通知 RP，不要放在确认页上。直接调用 `BackchannelLogoutService` 的宿主不要再渲染它，否则 RP 会收到两次通知。`extensions.GetWicketSignoutFrameCallbackUrl` 的弃用注释说登出上下文不取当前会话，该说法已不适用。

确认页用 POST 提交，保留 `logoutId`，带防跨站请求伪造的令牌，并在 `SignOut` 之前再调用一次 `GetLogoutContext`，才能通知到等待确认期间登录的 RP。收到用户的确认后直接登出，不要再看 `ShowSignoutPrompt()`，它可能仍为 true，再问一次就永远登不出去。

须在 `SignOut` 之前取上下文。同一请求里先登出再取，默认的会话实现仍能给出 iframe；换了请求再取，`SignOutIFrameUrl` 可能为空，RP 得不到通知。没有已登录用户、登出请求也没有点名会话时记一条 Info（前缀 `logout context:`），只含客户端标识。

返回错误而上下文不为 nil 时，记录错误并继续登出；上下文为 nil 时按故障处理。`ClientName` 与 `Parameters` 显示时须转义。

完整示例，GET 与 POST 用同一个处理函数：

```go
import (
	"html/template"
	"log/slog"
	"net/http"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/services"
)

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
```

- 登出页的地址须是 `UserInteraction.LogoutUrl`，参数名须与 `UserInteraction.LogoutIdParameter` 一致，并挂在建立请求作用域的中间件之内。
- 防跨站请求伪造用标准库的 `http.CrossOriginProtection`；已有令牌机制的宿主可以沿用自己的。它放行既没有 `Sec-Fetch-Site` 也没有 `Origin` 的请求，认证 cookie 仍应设 `SameSite`。
- 要自动跳回客户端的宿主，应等 iframe 加载完再跳转，否则通知可能发不出去。
- 认证 cookie 为 `SameSite=Strict` 时，从 RP 发起的登出到达登出页时看不到已登录用户，因此总会要求确认。
- 自行实现 `services.UserSession` 的宿主没有「同一请求里先登出再取」的兜底，除非另外提供 `RequestSessionId() string` 与 `EndedSession(context.Context) *session.Record` 两个方法（语义见 `services/impl.UserSession`）。
- 直接调用 `services/impl.NewInteractionService` 的代码须再调用 `SetLogoutContextChecks`，否则总要求确认，也不返回地址。
- 自行拼装服务并替换 `validators.EndSessionRequestValidator` 的宿主，须保证校验成功意味着 `id_token_hint` 已验签。

消息句柄带类型：`logoutId`、`errorId`、`endSessionId` 不能互相代替。类型写在 `messages.LogoutMessage`、`messages.ErrorMessage`、`contexts.LogoutNotificationContext` 的 JSON 方法里（字段 `MessageType`），用 JSON 序列化的自定义 `storage.MessageStore` 自动得到保护；用其他序列化方式的须自行区分。把这些类型嵌入自己的结构再输出 JSON 会丢失自己的字段，应改用具名字段。

#### 宿主绕过 end-session 时触发 back-channel logout

上文的触发点只有一个：浏览器加载 `/connect/endsession/callback` 回调 iframe。宿主自己的登出页不经 `/connect/endsession`（例如直接 `SignOut` 后重定向），或不渲染、浏览器未加载回调 iframe 时，wicket 不会发送 logout token。此时宿主可在自己的登出请求中，**在 `SignOut` 之前**从请求作用域解析 `services.UserSession` 与 `services.BackchannelLogoutService`，用当前会话构造 `contexts.LogoutNotificationContext` 并直接调用服务（wicket 的 `services/impl.InteractionService.GetLogoutContext` 为 `SignOutIFrameUrl` 构造登出上下文时，`SubjectId`、`SessionId`、`ClientIds` 这三项在有已登录用户时取自当前会话，否则取自登出消息）。直接调用服务与渲染 `SignOutIFrameUrl` 只能二选一，两样都做时 RP 会收到两次通知：

```go
import (
	"net/http"

	"github.com/gonewx/godi"

	"github.com/gonewx/wicket/auth"
	"github.com/gonewx/wicket/extensions"
	"github.com/gonewx/wicket/hosting"
	"github.com/gonewx/wicket/models/contexts"
	"github.com/gonewx/wicket/services"
)

func logout(w http.ResponseWriter, r *http.Request) {
	scope := hosting.ScopeFrom(r.Context())
	userSession := godi.GetRequired[services.UserSession](scope)
	backChannel := godi.GetRequired[services.BackchannelLogoutService](scope)

	// 先读会话：SignOut 会清除会话 cookie，之后本请求再读不到 sid 与客户端列表。
	if user := userSession.GetUser(); user != nil {
		clientIds, err := userSession.GetClientList()
		if err == nil && len(clientIds) > 0 {
			// 阻塞至多约 5 秒；投递失败只记日志，返回值恒为 nil。
			_ = backChannel.SendLogoutNotificationsAsync(&contexts.LogoutNotificationContext{
				SubjectId: extensions.GetSubjectIdFromPrincipal(user),
				SessionId: userSession.GetSessionId(),
				ClientIds: clientIds,
			})
		}
	}

	authn := godi.GetRequired[auth.Service](scope)
	if err := authn.SignOut(r, w, "", auth.NewProperties()); err != nil {
		http.Error(w, "sign-out failed", http.StatusInternalServerError)
		return
	}
	// 宿主若还要删除会话记录（session.Store.DeleteSession），放在这里，即投递之后。
	http.Redirect(w, r, "/", http.StatusFound)
}
```

调用时序：
- **在 `SignOut` 之前读取并调用**：对缺省登出方案的 `SignOut` 会清除会话 cookie，之后 `UserSession` 读不到会话标识与客户端列表。`SignOut` 只清 cookie，不删除会话存储中的记录。
- **在删除会话记录之前调用**：投递前核对要求会话存储中存在该会话且未过期（见上文「投递前核对」）；宿主若自己删除记录（`session.Store.DeleteSession` 等），须放在调用之后，否则整轮不发送并记 Warn。

与回调路径的差异：
- **阻塞**：方法名为 `Async`，默认实现却在调用方 goroutine 上等待投递，至多约 5 秒（每次投递 5 秒上界，见上文「发送」）；到等待上界时仍未结束的投递在后台继续，直至其自身的 5 秒上界，因此调用返回时投递可能仍在进行；它使用自建的 `context.Background()`，不随宿主请求取消；宿主的登出响应会相应延迟。
- **失败只见于日志**：会话核对失败、通知构建失败与投递失败都记 Warn 后返回 nil；返回值不能用来判断是否送达。
- **无 300 秒时限**：上下文由宿主当场构造，不经登出上下文存储，handler 内的 300 秒时限不适用；重复调用会重复投递（每次 `jti` 不同）。
- **`Issuer` 不采用**：上下文的 `Issuer` 字段不被采用，logout token 的 `iss` 取当前 issuer（见上文「logout token」），宿主无需填写。
- **启用条件**：启用条件（`ServerSideSessions.Enabled` 与 `Endpoints.EnableCheckSessionEndpoint`）不满足时调用为空操作，不发送也不记日志；`ClientIds` 为空时同样直接返回。
- **核对规则不变**：同样只通知同时出现在上下文与会话记录中的客户端，`SubjectId` 须与会话记录一致（为空时取会话记录的 subject）。
- **不覆盖 front-channel**：该调用只发送 back-channel logout；front-channel 通知仍只由回调页的 iframe 产生，绕过回调时不会发出。

本节只覆盖宿主自己的登出请求；请求作用域之外（如管理面）的调用不在本文范围内。

## 存储端口（宿主实现）

存储端口分三族，宿主通过 `ServerConfig` 缝注入实现；未注入且未显式声明 `AllowInMemoryFallback()` 时装配启动失败。契约合规由 `storagetest` / `sessiontest` / `keymgmttest` 三套件校验。

### storage 族（`storage/interfaces.go`）

| 接口 | 用途 |
|------|------|
| `ClientStore` | 客户端注册查询（可选缝 `SetClientStore`，与 `SetClients` 互斥） |
| `ClientOriginLookup` | 按 CORS origin 查询 client；注入的 client store 须同时实现 |
| `ResourceStore` | API/Identity 资源 |
| `AuthorizationCodeStore` | 授权码（带句柄、版本化轮换） |
| `RefreshTokenStore` | 刷新令牌（带句柄、版本化轮换） |
| `ReferenceTokenStore` | 引用令牌 |
| `PersistedGrantStore` | 宿主自行写入的持久化 grant（`RemoveAll` 按用户、client、会话、类型过滤删除）；wicket 签发的令牌不在其中，撤销一个用户的全部授权见「[按用户撤销授权](#按用户撤销授权)」 |
| `DeviceFlowStore` | 设备流记录 |
| `BackchannelAuthenticationRequestStore` | CIBA 请求状态 |
| `UserConsentStore` | 用户同意 |
| `SigningCredentialStore` | 签名凭据 |
| `ValidationKeysStore` | 验证密钥 |
| `AuthorizationParametersMessageStore` | 授权参数跨重定向持久化 |
| `PushedAuthorizationRequestStore` | 推送授权请求（RFC 9126）；PAR 启用时为特性条件必需缝，过期记录由宿主调用 `RemoveExpired` 回收 |

存储缝分类：`AuthorizationParametersMessageStore` 与 `ClientStore` 为可选缝（未注入时 `Freeze()` 记 WARN、不失败），其余十条为必需缝。

client 读路径哨兵：`storage.ErrNotFound`（client 不存在）、`storage.ErrInvalidClientConfiguration`（记录存在但配置校验失败）；判定函数 `extensions.IsClientRejected(err)` 对二者返回 true。存在性闸门：token 端点客户端认证（含 device authorization、CIBA、revocation 共用的认证器）对被拒 client 答 `invalid_client`，内省答 `{"active":false}`，userinfo / end_session 走既有无效令牌处置；client store 其他错误一律 5xx（认证路径为 500 固定体 `Internal Server Error`）。外部资源服务器离线验签 JWT 不经 wicket，接受到 `exp` 为止。reference token 读路径哨兵：`GetReferenceToken` 返回 `storage.ErrNotFound`（可 `%w` 包装）或 `nil, nil` 走无效令牌处置（内省 `{"active":false}`，userinfo 401 `invalid_token`），其他错误一律 500 固定体。详见 [存储持久化接入指南](./storage-persistence-guide.md)。

### 句柄的存储键

授权码、refresh token、reference token、设备码与 user code 在交给存储之前可以换成存储键。键以 `wicketh1_` 开头，共 52 个字符。需要按句柄查自己的存储时，用 `storage.HandleKey` 计算。

注入了授权码、refresh token、reference token 或设备流存储的宿主，必须用 `SetHandleStorage` 选择一档，否则 `Freeze` 失败。只用内存存储时默认为 `HandleStorageHashed`。

| 值 | 新记录 | 能找到 | 什么时候用 |
|---|---|---|---|
| `HandleStorageRaw` | 原文键 | 两种 | 滚动升级的第一步，旧版实例还在运行 |
| `HandleStorageHashed` | 散列键 | 两种 | 旧版实例都已停止 |
| `HandleStorageHashedOnly` | 散列键 | 只有散列键 | 全新部署，或存储中已没有原文 |

升级顺序、回退与迁移旧记录见[存储持久化接入指南 · 升级到散列存储键](./storage-persistence-guide.md#升级到散列存储键)。

**没有覆盖的：**

- 升级前写入的记录在到期、撤销或迁移之前仍是原文；升级前的备份一直是原文。
- CIBA 的请求编号与通知令牌仍以原文保存。
- user code 默认只有 9 位数字。没有设置共享密钥时，拿到存储的人能立即还原它，启动时会记 WARN。要用密钥保护，须**同时**调用 `EnableDataProtection` 与 `SetDataProtectionKey`；只调用后者，`Freeze` 会失败。各实例的密钥须相同。首次设置或更换密钥时，滚动期间部分设备登录要重来。
- 不经 `di` 组合根、自行拼装服务的宿主，存储仍收到原文。
- `PersistentGrantOptions.DataProtectData` 不起作用。
- 记录中的用户标识、声明等仍是明文。

含非 ASCII 或控制字符的句柄，以及去掉标点、忽略大小写后含 `wicketh1` 的句柄，任何一档都只按散列键存取。选 `HandleStorageRaw` 时也是如此，旧版实例查不到它们。

自定义字母型 user code 时，验证页须先把用户输入统一成生成器的大小写与分隔符。不要在日志中记录存储键。

### session 族（`session/session.go`）

| 接口 | 用途 |
|------|------|
| `session.Store` | 服务端会话（`SessionID` 键、按 subject 批量吊销、过期清理） |

### keymgmt 族（`keymgmt/record.go`）

| 接口 | 用途 |
|------|------|
| `keymgmt.RecordStore` | 签名密钥记录（乐观并发、四阶段生命周期） |

内存实现（开发用）通过 `di/inmemory.go` 的扩展方法注册；持久化适配器接入见 [存储持久化接入指南](./storage-persistence-guide.md)。
