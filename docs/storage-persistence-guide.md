# 存储持久化接入指南

> 状态：**目标形态已落地**。本文对应 wicket `v0.30.0`，契约套件 `storagetest` / `sessiontest` / `keymgmttest` 为 `7.1.0`（自 `v0.27.0` 起；`v0.18.0` 至 `v0.26.0` 为 `7.0.0`；`v0.15.0` 至 `v0.17.0` 为 `6.0.0`；`replaytest` 单独计版本，为 `1.0.0`；`v0.13.0` 至 `v0.14.0` 为 `5.0.0`，`v0.10.0` 至 `v0.12.0` 为 `4.0.0`，`v0.8.0` 至 `v0.9.1` 为 `3.0.0`）；从 `7.0.0` 升级见「[升级到契约套件 7.1.0（v0.27.0）](#升级到契约套件-710v0270)」，从 `6.0.0` 升级见「升级到契约套件 7.0.0（v0.18.0）」，从 `5.0.0` 升级见「升级到契约套件 6.0.0（v0.15.0）」，从 `4.0.0` 升级见「升级到契约套件 5.0.0（v0.13.0）」，从 `3.0.0` 升级见「升级到契约套件 4.0.0（v0.10.0）」，从 `2.0.0` 升级见「升级到契约套件 3.0.0（v0.8.0）」，更早的 `1.1.0` 升级见「升级到契约套件 2.0.0（v0.5.0）」；从 `v0.13.0` 升级到 `v0.14.0` 契约套件不变、适配器无须改动，宿主侧变化（过期会话记录只由 `DeleteExpired` 回收、开启撤销开关时 `cutoff` 对齐保留期）见「驱动清理」与 `CHANGELOG.md` 的 `[0.14.0]`；从 `v0.15.0` 升级到 `v0.16.0`、`v0.17.0` 契约套件与存储端口均不变，宿主侧变化见 `CHANGELOG.md` 的 `[0.16.0]` 与 `[0.17.0]`。使用 Go 1.27 工具链时适配器仓即可直接 `require github.com/gonewx/wicket`。
> 权威约束见 ARCHITECTURE-SPINE（AD-2 至 AD-22；该文档位于开发工作区 `_bmad-output/` 下，不随发布产物分发，适配器作者如需查阅请自开发仓库获取）。

## 概述

wicket 的存储端口分三族，职责与持久化必要性各不相同：

| 端口族 | 位置 | 存的是什么 | 不持久化的后果 |
| --- | --- | --- | --- |
| `storage` | `storage/interfaces.go` | 授权码、refresh token、reference token、用户同意、grant、设备码、CIBA 请求；可选的 client 读取与 client 注册、推送授权请求（PAR） | 进程重启后已签发的 refresh token 与 reference access token 全部失效；多副本部署下授权码换令牌随机失败，reference access token 的内省结果随副本而异；推送到一个副本的 `request_uri` 到另一个副本得 `invalid_request_uri`；已注册的 client 重启即丢失 |
| `session` | `session/` | 服务端会话记录 | 重启即全员登出；多副本下会话不共享 |
| `keymgmt` | `keymgmt/` | 签名密钥及其轮换状态 | 每次重启换签名密钥，已签发的 JWT 全部验签失败 |

**只用外部凭据验签的宿主不受影响。** `oidcverify` / `wechatverify` / `phoneverify` 三个包无状态、不依赖任何 store（AD-13）。若你的应用只需"客户端拿到 Apple/Google/微信令牌，后端验签换取本地身份"，可以完全不装配 store，也不需要读本文余下部分。

## 何时需要持久化

需要：以完整 OIDC 授权服务器形态部署——对外暴露 `/connect/authorize`、`/connect/token` 端点，服务第三方 client，或需要跨应用 SSO、Web 授权码流、服务端会话。

不需要：仅使用外部 IdP 验签能力（见上）。此时 wicketserver 的 quickstart 装配形态即可参考。

## 分层职责

```
宿主应用
    │
    ├── 提供基础设施句柄（连接池、DSN）
    ├── 执行适配器仓的迁移
    ├── 构造适配器实例 → 注入 ServerConfig
    └── 驱动清理循环（wicket 不自起后台任务）
    │
    ↓
适配器平级仓（如 PostgreSQL 适配器）
    │
    ├── 实现 wicket 的 store 端口
    ├── 自有 migrations（表所有权归适配器仓）
    └── 通过 storagetest 契约套件，暴露 ConformsTo()
    │
    ↓
wicket 主模块
    │
    ├── 定义端口接口与契约语义
    ├── 提供内存默认实现（开发用）
    └── 提供 storagetest 契约套件
```

三条边界规则：

- **wicket 主模块零数据库依赖**（AD-2）。持久化实现一律在平级仓，这样只用验签能力的宿主不会继承 Postgres 驱动。
- **宿主不实现 store**（AD-7）。现有适配器不敷使用时，向适配器仓贡献或新建适配器仓，而不是在宿主里写一份。
- **表所有权归适配器仓**。迁移文件随适配器分发，宿主只负责按序执行。

## 宿主装配

### 注入 store

每个 store 端口都有 `ServerConfig` 注入缝。须在 root 自己的配置上注入（`root.ServerConfig()`）；`di.NewServerConfig()` 得到的是与任何 root 无关的配置，注入到它上面不起作用：

```go
cfg := root.ServerConfig() // root 由 di.NewRoot() 得到

cfg.SetAuthorizationCodeStore(pgadapter.NewAuthorizationCodeStore(pool))
cfg.SetRefreshTokenStore(pgadapter.NewRefreshTokenStore(pool))
cfg.SetReferenceTokenStore(pgadapter.NewReferenceTokenStore(pool))
cfg.SetUserConsentStore(pgadapter.NewUserConsentStore(pool))
cfg.SetPersistedGrantStore(pgadapter.NewPersistedGrantStore(pool))
cfg.SetDeviceFlowStore(pgadapter.NewDeviceFlowStore(pool))
cfg.SetBackchannelAuthenticationRequestStore(pgadapter.NewBackchannelAuthenticationRequestStore(pool))
cfg.SetSessionStore(pgadapter.NewSessionStore(pool))
cfg.SetRecordStore(pgadapter.NewKeyRecordStore(pool)) // 签名密钥记录，仅启用自动密钥管理时使用
cfg.SetDistributedCache(cache)                        // 设备码轮询节流用，见下
cfg.SetHandleStorage(storage.HandleStorageHashedOnly) // 全新部署；已有部署见下
```

注入了授权码、refresh token、reference token 或设备流存储的宿主必须用 `SetHandleStorage` 选档，否则 `Freeze()` 失败。`HandleStorageHashedOnly` 只适用于存储中没有任何授权记录的全新部署；已有部署按[升级到散列存储键](#升级到散列存储键)选档。

`SetDistributedCache` 也是必需缝：设备授权流用它记录每个设备码的上次轮询时刻，以判定 `slow_down`。它接受实现 `services.DistributedCache`（`Get` / `Set` / `Remove`）的共享缓存，如 Redis 的薄封装；PostgreSQL 适配器不提供它，由宿主注入。漏掉它时，即使其余 store 都已注入，`Freeze()` 也会以 `store seam "distributed cache" not injected by host …` panic。单实例部署可显式注入 `services/memory.NewMemoryDistributedCache()`。

传入 nil 的 store 时，`Freeze()` 会列出全部有问题的设置并失败：

- 声明了 `AllowInMemoryFallback` 时，直接传 nil 等于没有设置，使用内存后备。没有声明时失败。
- 装着 nil 指针的接口值一律失败，内存后备也不生效。常见原因是构造函数出错后没有检查。
- 没有启用自动密钥管理时的 `SetRecordStore`，没有启用服务端会话与登出撤销时的 `SetSessionStore`，以及没有启用相应功能时的 PAR store 与重放登记，不检查。
- `SetClientStore(nil)` 表示使用 `SetClients` 的列表。

经 `SetXxxStoreProvider` 给出的函数不会在 `Freeze()` 调用，它返回 nil 时要到首次使用才失败；签名凭据的 provider 例外，`Freeze()` 会调用它。

### 签名密钥存储

本节适用于启用了[自动签名密钥管理](./api-contracts.md#自动签名密钥管理默认关闭)的宿主、直接用 `keymgmt.NewManager` 构造密钥管理器的宿主，以及 `keymgmt.RecordStore` 的适配器。`SetRecordStore` 注入的存储只在启用自动密钥管理时用于签名，未启用时只供导出旧公钥；它仍是必需缝，未注入时 `Freeze()` 照常失败。

**对存储的要求：**

- **从主库读。** `List` 读到落后的副本时，密钥仍不会无限增加，但轮换前后可能短暂无法签名，几个实例也可能各建一把密钥。
- **遵守 `ctx`。** 管理器在自己的 goroutine 里读写存储，`ctx` 带 10 秒内的期限，但**不带请求的 context 值**（租户、事务、追踪等），存储不得依赖它们。`ExportValidationMaterial` 除外，它直接使用调用者的 `ctx`。存储不理会期限、一直不返回时，管理器无法再发起刷新，只能重启恢复。
- **只删除已是 `retired` 的记录**，并且要等所有实例都读到这个阶段之后（至少一个 `CacheTTL` 加 10 秒）。其他阶段的公钥仍在 JWKS 中，删掉会使已签发的令牌验不过。
- **`NotAfter` 为零的 `active` 记录**只可能由宿主写入。它不到期，也不轮换，一直发布，并一直占用下述数量名额。

**存储故障期间**，签名与公钥集合都沿用上一份快照，期限为 `ActivationLeadTime`（至少按 `CacheTTL` 加 `ClockSkew` 计）减去 `ClockSkew`，最多 24 小时，默认配置下为 23 小时 55 分；到期后两者都返回错误。已过 `NotAfter` 的密钥在这期间也不会用来签名。读取失败后按 1、2、4……最多 30 秒的间隔重试。

**宿主自己写入新的 `active` 记录时**，只要旧密钥仍可用，新密钥要等到 `CreatedAt` 加 `ActivationLeadTime`（默认 24 小时，至少为 `CacheTTL` 加 `ClockSkew`）之后才用来签名，这样依赖方能先取得它的公钥。`Priority` 更高、`NotBefore` 已过都不会提前。写入 `DefaultAlgorithm` 以外的算法时，它只服务于列出该算法的请求，不会成为默认，除非 `Priority` 更高；前提是默认算法的密钥已经建出，首次启用时的先后见[运行中的行为](./api-contracts.md#运行中的行为)。要立即切换，须同时撤下全部旧的可用记录，管理器在下次刷新时改用新密钥：

- 普通换钥：把旧记录改为 `retained`，公钥继续发布到 `RetainUntil`，已签发的令牌仍能验证。
- **因密钥泄露换钥：必须把旧记录改为 `retired`**，未启用的 `candidate` 若也泄露，一并处理。只写入新记录时，泄露的密钥还会继续签名；改为 `retained` 时不再签名，但公钥仍在 JWKS 中，伪造的令牌仍能通过验证。随后重启全部实例，丢弃内存中的旧快照。依赖方自己缓存的 JWKS 过期之前，仍可能信任旧公钥。完整步骤见[撤下泄露的密钥](./api-contracts.md#撤下泄露的密钥)。

**升级时**先把共用同一存储的全部实例升级完，再更换数据保护密钥或收紧 `AllowedAlgorithms`。旧版本的实例遇到自己不能用的活动密钥时会反复新建密钥，不受下述限制约束。

**密钥数量有上限。** 只看未到期的记录，即阶段为 `candidate` 或 `active` 且未过 `NotAfter` 的，不论本实例能否使用，条数记为 n：

| 情形 | 规则 |
| --- | --- |
| 本实例没有可用密钥，n < 16 | 立即新建；n ≥ 8 时记 WARN |
| 同上，16 ≤ n < 48 | 距最近一条记录的创建时间满 2^(n−16) 分钟才新建，其间记 ERROR，`retryAt` 为下次可新建的时刻 |
| n ≥ 48 | 不再新建，轮换也停止，记 ERROR |

ERROR 在情况出现或变化时立即记一次，此后每小时一次。生成或保护新密钥失败时的 WARN（`a signing key could not be created`）也是如此。

新建的密钥读回后不可用，或过了一个 `CacheTTL` 仍读不到时，本进程 1 小时内不再新建，再次发生则为 2、4、8……小时。

- 条数增加通常是因为数据保护密钥每次部署都在变。经容器启用时，`Freeze()` 会拒绝随机密钥，但认不出每次部署都换的密钥。约每 3 天或更频繁地更换它，最终会中断签名。
- 原因消除后会自行恢复，最多等完当前这一次间隔；间隔翻倍，所以最长的等待与故障已持续的时间同一量级。
- 各用一把数据保护密钥的实例组共用同一存储时，不宜超过 24 组。

**需要立即恢复时**，先消除原因，再读出全部未到期的记录，把确认没有任何实例能用的改为 `retained`，`RetainUntil` 设为 `NotAfter` 加保留期，并按读到的版本 `Update`，版本冲突则重读重试。这些公钥仍会发布，但不再计入 n，管理器下次刷新即可新建密钥。

### 禁止混合注入

生产装配下**未注入的 store 应启动即失败**，而不是静默回退内存（AD-4）。混合注入会造出一个多副本下必然失败的系统：授权码在节点 1 的内存里，token 请求打到节点 2 就查不到，用户看到随机的登录失败。

开发模式下若确实要用内存实现，须显式声明：

```go
// 仅开发环境 —— 生产装配省略此调用，未注入的 store 会导致启动失败
cfg.AllowInMemoryFallback()
```

### 可选缝：authorization parameters message store 与 client store

`storeSeams()` 中的每条缝都带类别：`AuthorizationParametersMessageStore` 与 `ClientStore` 两条为**可选缝**，client registration store 一条与 PAR 的两条（pushed authorization request store、pushed authorization data protection）为**特性条件必需缝**（见下文「注入可写 client 注册存储」「注入 PAR 存储与 PAR 数据保护」），其余十条为必需缝。可选缝未注入时 `Freeze()` 不失败，也不需要 `AllowInMemoryFallback()`；`Freeze()` 为每条未注入的可选缝记一条 WARN（只记一次，不随解析反复输出）。未调用 `SetLogger` 或调用 `SetLogger(nil)` 时，WARN 照样经默认 logger（`server.DefaultLogger()`）输出；要由宿主的 logger 接收，须在 `Freeze()` 之前调用 `SetLogger`，之后仍可调用，但不会补发已发出的告警：

- 未注入 `AuthorizationParametersMessageStore`：不在服务端保存授权参数。
- 未注入 `ClientStore`：client 来自 `SetClients` / `SetClientsProvider` 的静态列表，由内存实现提供。经 `SetClientRegistrationStore` 注入的值同时填充这条缝，此时不记 WARN。

实现 `AuthorizationParametersMessageStore` 时，句柄不存在、已过期或解不开，`Read` 须返回 `storage.ErrNotFound` 或 nil 消息，授权回调据此显示错误页，并记一条 INFO（匿名请求就能触发，所以不用 WARN）。其他错误都视为存储故障，记 ERROR，端点答 500，用户可稍后重试同一地址。把参数加密放进句柄的实现尤其要注意：句柄来自浏览器，解密失败不能当作故障返回，否则任何人改一下地址就能让端点答 500。`storage/impl/protected_data_message_store.go` 的 `ProtectedDataMessageStore` 遇到解不开的句柄返回普通错误，照它编写或包装它时，要把这些错误转成 `storage.ErrNotFound`。

### 注入 client store

client 默认经 `SetClients` 静态列表喂入。需要运行期增删 client（如存数据库）时，改用注入缝：

```go
cfg.SetClientStore(pgadapter.NewClientStore(pool))
```

约束：

- **与 `SetClients` / `SetClientsProvider` 互斥。** 同时设置时 `Freeze()` panic，信息点名 client store 与 `SetClients`；不设静默优先级。
- **注入值须同时实现 `storage.ClientOriginLookup`**（`FindClientsByAllowedOrigin(ctx, origin)`：按 origin 精确匹配 `AllowedCorsOrigins`，不过滤 `Enabled`、不做配置校验，无命中返回空切片与 nil）。CORS 判定经它查询，与 client 读路径同源；未实现时 `Freeze()` panic。命中的 client 须 `Enabled` 且通过配置校验才放行 origin，注入值与静态列表规则相同；查询出错则拒绝该 origin 并记日志。调用 `EnableCors` 后，每个带 `Origin` 的跨源请求都在认证 client 之前查询一次：须为来源建索引，开放动态注册并打开 `PublicClientCors` 时还须限制注册数量，见[浏览器跨源访问](./api-contracts.md#浏览器跨源访问cors)。
- **读路径恒包 `ValidatingClientStore`。** 容器解析 `storage.ClientStore` 得到包着注入值的配置校验装饰器，注入值与静态列表两条路径一致。
- 注入值的生命周期归宿主：容器不关闭它。

### 注入可写 client 注册存储

动态客户端注册这类特性需要一个可写的 client 端口 `storage.ClientRegistrationStore`。它内嵌 `ClientStore`，读与写落在同一个值上，避免「注册成功却查不到」：

```go
cfg.SetClientRegistrationStore(pgadapter.NewClientRegistrationStore(pool))
```

端口方法：

| 方法 | 语义 |
|------|------|
| `RegisterClient(ctx, *models.ClientRegistration) (int, error)` | insert-only，返回修订号 1；client id 已存在或曾被删除（墓碑）返回 `ErrDuplicateHandle`，原记录不变 |
| `FindClientRegistration(ctx, clientId)` | 返回注册记录；缺失（含已删除）返回 `ErrNotFound` |
| `UpdateClientRegistration(ctx, *models.ClientRegistration, expectedRevision) (int, error)` | 修订号与存储值一致才替换，返回提交后的修订号（期望值 +1）；不一致返回 `ErrVersionConflict` 且记录不变；缺失返回 `ErrNotFound` |
| `RemoveClientRegistration(ctx, clientId, expectedRevision)` | 修订号一致才删除并留墓碑；冲突与缺失同上 |
| `FindClientById(ctx, clientId)` | 返回已注册记录中的 client，供既有读路径使用 |
| `FindClientsByAllowedOrigin(ctx, origin)`（`storage.ClientOriginLookup`，注入值必须实现） | 返回 `AllowedCorsOrigins` 精确命中 origin 的已注册 client，不过滤 `Enabled`；更新后按新 origin 命中，已删除者不返回；无命中返回空切片与 nil |

- **修订号由 store 分配。** 入参记录的 `Revision` 被忽略；冲突时调用方重新加载后重试，store 不自行解决冲突。
- **墓碑永久保留。** 已删除的 client id 不会被重新注册，防止已删 client 同名复活后接手它签发过的凭证。
- **不提供** 按注册访问令牌摘要查找、无过滤条件的全量枚举与 `RemoveExpired`；记录不带 issuer 字段。
- **记录类型** `models.ClientRegistration`：`Client`、`Revision`、`RegistrationAccessTokenDigest`、`RegistrationTime`。
- **client 以不透明字节落盘。** 适配器用 `storage.EncodeClient` 序列化 `*models.Client`（带版本号的封套，含 `AllowedGrantTypes`），用 `storage.DecodeClient` 还原；未知版本、损坏输入返回错误，不返回半成品 client。适配器只把字节与可见字段（client id、修订号、摘要、注册时间）入库。codec 按原样编码 `Secret.Value`，不做哈希或保护：调用方必须在 client 中存放 secret 的哈希，不得存明文。
- **新旧版本并存时会丢字段。** 旧版 wicket 不认识新版给 `models.Client` 增加的字段，读出再写回时会丢掉它们，不报错。升级说明列出新的 client 字段时，滚动升级期间应在代理上暂停 `/connect/register` 的 GET 与 PUT：PUT 替换整条记录，GET 对使用 secret 的 client 会轮换 secret，也会写回。等旧版实例全部停止后再恢复。退回旧版时同样如此。

注入约束：

- **注入值须同时实现 `storage.ClientOriginLookup`**，否则 `Freeze()` panic。该值同时充当 client store 缝：容器解析 `storage.ClientStore` 得到包着它的 `ValidatingClientStore`，CORS 判定也经它的 origin 查询（命中的 client 须 `Enabled` 且通过配置校验）。
- **与 `SetClientStore`、`SetClients` / `SetClientsProvider` 互斥。** 并用时 `Freeze()` panic，信息点名两者；不设静默优先级。
- **特性条件必需。** 依赖该端口的特性启用后，未注入即 `Freeze()` panic，`AllowInMemoryFallback()` 不豁免，也没有逐缝回退声明；开发环境需要内存实现时显式注入 `memory.NewMemoryClientRegistrationStore()`。没有依赖特性时该缝不校验，任何代码路径都不会取用可写端口。目前唯一的依赖特性是动态客户端注册（`clientregistration.Enable`，见 [API 契约](./api-contracts.md#动态客户端注册rfc-7591)）；不启用它时现有装配行为不变。
- 注入值的生命周期归宿主：容器不关闭它。

适配器用 `storagetest.RunClientRegistrationStoreSuite` 验证合规性（见下文「校验适配器合规性」）。

`ClientStore.FindClientById` 的错误语义：

| 情形 | 返回 |
|------|------|
| client 不存在 | `storage.ErrNotFound`（不得返回 `(nil, nil)`；装饰器也会把 `(nil, nil)` 改写为 `ErrNotFound`） |
| 记录存在但配置校验失败（含依赖未启用的特性） | 装饰器返回包 `storage.ErrInvalidClientConfiguration` 的错误（带 clientId 与校验信息），并记 Error 日志 |
| 基础设施故障 | 原样返回该错误（勿包成 `ErrNotFound`） |

### 注入 PAR 存储与 PAR 数据保护

推送授权请求（PAR，RFC 9126）需要两条缝：保存推送参数的存储端口 `storage.PushedAuthorizationRequestStore`，以及只作用于 PAR 载荷的数据保护缝。

```go
cfg.SetPushedAuthorizationRequestStore(pgadapter.NewPushedAuthorizationRequestStore(pool))
cfg.SetPushedAuthorizationDataProtectionProvider(hostProtectionProvider) // 真正加密/认证的实现
cfg.EnablePushedAuthorizationRequests(pushedauth.Options{RequestUriLifetime: 90 * time.Second})
```

`SetPushedAuthorizationRequestStoreProvider(func() storage.PushedAuthorizationRequestStore)` 为 provider 形态：`Freeze()` 不调用 provider，只检查是否已设置；provider 在特性首次取用存储时调用一次，届时返回 nil 即按未注入报错。

**句柄与键。** 发给 client 的 `request_uri` 形如 `urn:ietf:params:oauth:request_uri:<随机串>`（前缀常量 `storage.PushedAuthorizationRequestURIPrefix`），由 `storage.NewPushedAuthorizationRequestURI()` 生成：前缀 + `crypto/rand` 32 字节的 RawURL base64；随机源失败返回 `("", err)`。store 从不见原始 URN，只见 `storage.PushedAuthorizationRequestKey(requestURI)` 求得的键——写入方与解析方的唯一入口，返回 `base64.RawURLEncoding(sha256(完整 URN))`，恒 43 字符、字符集 `[A-Za-z0-9_-]`；无前缀或前缀后为空返回 `storage.ErrInvalidRequestURI`。store 不生成句柄。

端口方法：

| 方法 | 语义 |
|------|------|
| `StorePushedAuthorizationRequest(ctx, key, *models.PushedAuthorizationRequest)` | insert-only；键已存在返回 `ErrDuplicateHandle`，原记录不变 |
| `GetPushedAuthorizationRequest(ctx, key)` | 只读取用，不删除；返回独立副本；缺失返回 `ErrNotFound` |
| `TakePushedAuthorizationRequest(ctx, key)` | 原子取出：命中即删除并返回独立副本；同一键的并发取出恰一个成功，其余得 `ErrNotFound` |
| `RemoveExpired(ctx, cutoff) (int, error)` | 只回收 `RetentionExpiration` 严格早于 cutoff 的记录，返回计数 |

- **记录类型** `models.PushedAuthorizationRequest`：可见字段 `ClientId`、`CreationTime`、`EntryExpiration`、`RetentionExpiration`，以及不透明的 `Payload`。不带 issuer 字段。
- **两种时限。** `EntryExpiration` 是 `request_uri` 作为入口的有效期截止，由核心判定；`RetentionExpiration` = 入口有效期 + 交互往返（登录、同意）宽限，是回收的唯一依据。入口期已过但保留期未过的记录不得回收。读与取出都不判过期。
- **不提供** 按 client 或全量枚举，也没有存储缝的回退声明。
- **载荷经 PAR 数据保护。** 核心用 `storage.ProtectPushedAuthorizationParameters(protector, params)` 把参数编码成版本容器（`Version`=1、`DataProtected`=true、保护后的字节），用 `storage.UnprotectPushedAuthorizationParameters` 还原；nil protector、未知版本、未标记保护、损坏字节或保护器拒绝一律报错，不返回半成品参数。适配器只把字节与可见字段入库。

PAR 数据保护缝：

- **保护器固定 purpose。** 只经 `provider.Create(storage.PushedAuthorizationRequestPurpose)`（`"wicket.PushedAuthorizationRequest"`）取得，只用于 PAR 载荷与 authorize 签发的进入回执（二者靠内容中的种类标记区分）。
- **拒绝默认实现。** 默认的 `services/impl.DataProtectionProvider` 只做 base64url 编码，注入到这条缝时 `Freeze()` 必 panic（无论 PAR 是否启用），信息点名该缝。
- **无回退。** 这条缝没有任何回退声明。
- **与全局绑定相互独立。** 容器里的 `dp.DataProtectionProvider` 绑定（key management 私钥记录、message cookie 等用它）默认只做编码，开启数据保护后改用 AEAD（见 [API 端点 · 数据保护](./api-contracts.md#数据保护aead默认关闭)）；PAR 缝不进容器，也不影响它。未开启数据保护时把 `root.DataProtectionProvider()` 注入这条缝，同样按默认实现被 `Freeze()` 拒绝；开启后可以注入。

注入约束：

- **特性条件必需。** PAR 启用后，两条缝任一未注入即 `Freeze()` panic，信息点名缺失的缝，`AllowInMemoryFallback()` 不豁免；开发环境需要内存存储时显式注入 `memory.NewMemoryPushedAuthorizationRequestStore()`。PAR 未启用时两条缝不校验、不记 WARN，任何代码路径都取不到端口或保护器。
- **启用开关。** 以 `cfg.EnablePushedAuthorizationRequests(pushedauth.Options{...})` 启用（`Freeze()` 之前调用，见 [API 端点 · 推送授权请求](./api-contracts.md#推送授权请求par)），`cfg.PushedAuthorizationRequestsEnabled()` 查询。这是唯一开关：未调用时两条缝不参与校验，端点、discovery 宣告与 authorize 的 PAR 解析都不存在。
- **回收由宿主驱动。** 核心不清理 PAR 记录：被消费的记录由原子取出删除，过期未用的记录留在存储中，直到宿主定期调用 `RemoveExpired(ctx, cutoff)`（按 `RetentionExpiration` 回收，不会删除仍在交互往返中的记录）。
- 注入值的生命周期归宿主：容器不关闭它。

适配器用 `storagetest.RunPushedAuthorizationRequestStoreSuite` 验证合规性（见下文「校验适配器合规性」）。

### client 存在性闸门

client 被删除、禁用或配置失效后，它已签发的凭证随之失效；client store 故障则表现为服务端错误，而不是"凭证无效"。所有凭证兑换与内省路径对 client 加载做三分处置：`ErrNotFound` / `ErrInvalidClientConfiguration` → 无效凭证；其他错误 → 5xx。

| 路径 | client 已不可用 | client store 故障 |
|------|----------------|------------------|
| token 端点客户端认证（共享密钥、`private_key_jwt`、mTLS 三个认证器）：授权码、refresh、device code、CIBA、client_credentials、password 兑换都先经此重新加载 client | 400 `invalid_client`；请求带 `Authorization` 头时 401 `invalid_client` 并带 `WWW-Authenticate` | 500，固定体 `Internal Server Error`，不写 `invalid_client` / `invalid_grant` |
| device authorization、CIBA 发起、revocation 端点（共用上述认证器） | 各端点既有 `invalid_client` 应答 | 500 |
| 内省：JWT 的 `client_id` 与 reference token 的 `ClientId` | 200 `{"active":false}` | 5xx |
| userinfo：同上 | 既有 `invalid_token` 应答 | 5xx |
| end_session 的 `id_token_hint`（identity token 校验） | 既有无效 hint 处置 | 5xx |

令牌响应生成阶段在认证成功之后同一请求内会再次加载 client，仅竞态窗口可达，任何错误均为 5xx，保持不动。

经 RFC 7592 删除 client 时（见 [API 契约 · 删除](./api-contracts.md#删除)），注册记录先删除并立墓碑，闸门即刻生效；随后的级联撤销若有 store 失败，失败那一类记录留在 store 中，注册删除不回滚：授权码、refresh token、reference token 的残留由本闸门挡住；用户同意与 persisted grant 不是可兑换的凭证，不受本闸门覆盖，只能由宿主用 `services/impl.ClientGrantRevoker` 重试级联删除。设备码、PAR 请求与 CIBA 请求不级联删除，同样只靠本闸门。

**离线校验的外部资源服务器不受此闸门约束：** 资源服务器若自行用公开密钥验签 JWT access token 而不调用内省端点，则 client 删除后它仍会接受该 JWT，直到 `exp` 过期为止。需要及时失效时，缩短 access token 生命周期，或改用 reference token / 内省。

### 驱动清理

wicket **不自起常驻或定时的后台 goroutine**（AD-12），过期数据的清理由宿主按自身调度驱动：逐个调用自己注入的 store 实例的回收入口（`RemoveExpired`，会话 store 为 `DeleteExpired`）。容器不提供统一的清理入口，store 实例从宿主自己装配时持有的变量取得。少数操作会起短期 goroutine，例如背通道登出的投递，它可能在请求结束后继续，直到自身的超时。CIBA 的 ping 通知也在后台发送，每个最多 5 秒；根容器的 `Close` 等待进行中的 CIBA 决定与通知，最多 5 秒。自动密钥管理的刷新也是短期的：由请求触发，期限 10 秒（存储须遵守 `ctx`），同一时刻最多一个。自己构造 `keymgmt.Manager` 的宿主须在不再使用时调用 `Manager.Close`，它取消进行中的刷新并最多等待 5 秒；容器构造的管理器由根容器的 `Close` 关闭。

以下示例逐个调用回收入口：

```go
// 宿主装配时注入的实例，例如 cfg.SetRefreshTokenStore(refreshTokens)。
type expiredRemover interface {
    RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}
removers := map[string]expiredRemover{
    "refresh_tokens":      refreshTokens,
    "reference_tokens":    referenceTokens,
    "authorization_codes": authorizationCodes,
    "persisted_grants":    persistedGrants,
    "user_consents":       userConsents,
    "device_flow":         deviceFlowCodes,
    "backchannel":         backchannelRequests,
}

// 会话的有效保留期：只在声明了 SetRevokeGrantsOnSessionSubjectChange 时
// 生效，取 ExpiredSessionRetention，<= 0 时取 SessionLifetime；未声明时为 0
// （cutoff 即 now）。cfg 为宿主的 *di.ServerConfig，options 为宿主装配用的
// *config_options.WicketOptions。
var retention time.Duration
if cfg.RevokeGrantsOnSessionSubjectChange() && options.ServerSideSessions != nil {
    lifetime := options.ServerSideSessions.SessionLifetime
    if lifetime <= 0 {
        lifetime = 14 * 24 * time.Hour // 与核心一致：<= 0 时会话寿命取默认 14 天
    }
    retention = options.ServerSideSessions.ExpiredSessionRetention
    if retention <= 0 {
        retention = lifetime
    }
}

ticker := time.NewTicker(10 * time.Minute)
defer ticker.Stop()
for {
    select {
    case <-ticker.C:
        ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
        now := time.Now()
        for name, store := range removers {
            if _, err := store.RemoveExpired(ctx, now); err != nil {
                logger.Error("cleanup failed", "store", name, "err", err)
            }
        }
        // cfg.SetSessionStore(sessions) 注入的服务端会话 store。开启
        // SetRevokeGrantsOnSessionSubjectChange 时，过期会话须在保留期
        // （ServerSideSessions.ExpiredSessionRetention，<= 0 时等于
        // SessionLifetime）内留在存储中，cutoff 应不晚于 now − 保留期；
        // 未开启时可用 now。
        if _, err := sessions.DeleteExpired(ctx, now.Add(-retention)); err != nil {
            logger.Error("cleanup failed", "store", "sessions", "err", err)
        }
        cancel()
    case <-shutdown:
        return
    }
}
```

只列出宿主实际注入的 store；启用 PAR、DPoP 或 `private_key_jwt` 时，PAR 存储与重放登记（`replay.Registry`）同样按此回收。

会话 store 的过期记录只由 `DeleteExpired` 回收：核心的 `Coordinator.ValidateSession`（带 `sid` 的 access token 经 userinfo 或内省校验时调用）判定过期后只返回无效、不删除记录，会话恢复同样不删除。因此不调用 `DeleteExpired` 的宿主，会话存储会持续增长。未开启 `SetRevokeGrantsOnSessionSubjectChange` 时，同一主体在未过期的会话上重新登录也会经 `session.Store.RenewSession` 沿用原会话，该方法返回 `ErrSessionNotFound` 以外的错误时登录失败，所以每个会话存储（含自写的装饰器）都须真正实现它。开启「会话主体变化时撤销原会话授权」（`SetRevokeGrantsOnSessionSubjectChange`）时，会话 cookie 比记录多活一个保留期，同一主体重登沿用、换人登录撤销都依赖保留期内记录仍在，所以 `cutoff` 应不晚于 `now − 保留期`（见 [API 契约 · 同一主体重新登录沿用会话](./api-contracts.md#同一主体重新登录沿用会话)）。

清理只回收空间，**不承担正确性**——过期判定始终在 wicket 核心侧完成（AD-3 要素 6）。

reference access token 也在须回收之列：client 配置 `AccessTokenType=Reference` 时，令牌端点与授权端点每签发一个 access token（含每次 refresh 换发）就向 `ReferenceTokenStore` 写入一条记录。被撤销的记录会删除；过期而未被撤销的记录 wicket 不回收，须由宿主调用该 store 的 `RemoveExpired`，否则 store 持续增长（in-memory 回退表现为进程内存增长）。

为 Reference client 自备 store 时另有三点：

- `RefreshTokenStore` 须完整往返 refresh token 内保存的 access token 模型，至少包括 `ClientId` 与 `AccessTokenType`。refresh 换发时这两个字段改取兑换时 client 的当前配置，丢失它们不再使换发静默签发 JWT 或失败；但它们仍是 refresh token 记录的组成部分，契约套件逐项检查，往返要求不变。核心读写的是按资源分项的 `RefreshToken.AccessTokens`（键 `""` 为默认项，其余键为资源），每一项都须往返。其中 `Type` 决定刷新后的令牌是否绑定密钥、是否为引用形式，声明、受众与 `Confirmation` 也须往返，由 MUST 用例 `AccessTokenClaimsRoundTrip`、`AccessTokenAudiencesRoundTrip` 检查。`storagetest` 的 MUST 用例 `AccessTokenAndProofBindingRoundTrip` 经 `StoreRefreshToken` 与 `UpdateRefreshToken` 两条路径逐项检查 `AccessTokens` 各项的 `ClientId` 与 `AccessTokenType`。
- `ReferenceTokenStore.StoreReferenceToken` 失败时，wicket 不把 store 的错误文本写入响应或自身日志（只保留错误身份，可用 `errors.Is` / `errors.As` 取得），故障原因须由 store 在自己一侧记录；句柄是凭据，store 的错误文本与日志不应包含句柄或记录内容。
- `ReferenceTokenStore.GetReferenceToken` 未命中须返回 `storage.ErrNotFound`（可 `%w` 包装）或 `nil, nil`，其他错误被当作 store 故障，内省与 userinfo 答 500 固定体。此时 wicket 不把 store 的错误文本写入响应或自身日志（只保留错误身份，可用 `errors.Is` / `errors.As` 取得），故障原因须由 store 在自己一侧记录；句柄是凭据，store 的错误文本不应包含句柄。

启用 DPoP 时另有一点，适用于任何自备的 `RefreshTokenStore`：须持久化并往返 `RefreshToken.DPoPKeyThumbprint`（DPoP proof 密钥指纹，见 [API 契约 · DPoP](./api-contracts.md#dpoprfc-9449)）。public client 带 DPoP proof 获得的 refresh token 靠这个字段绑定到 proof 密钥；适配器丢失它，绑定即静默失效，持有被窃 refresh token 的一方无需私钥就能兑换。MUST 用例 `AccessTokenAndProofBindingRoundTrip` 经存储与更新两条路径检查它。同理，自备 client store 须往返 `Client.RequireDPoP`，丢失它会使按 client 强制 DPoP 静默失效；`RunClientRegistrationStoreSuite` 的夹具设 `RequireDPoP=true`，由 `MUST/RegisterRoundTrip`、`MUST/UpdateWithExpectedRevision` 等逐字段比对 client 的用例检出。自备 `AuthorizationCodeStore` 须往返 `AuthorizationCode.DPoPKeyThumbprint`（authorize 请求 `dpop_jkt` 预绑定的指纹，见 [API 契约 · `dpop_jkt` 预绑定](./api-contracts.md#dpop_jkt-预绑定rfc-9449-10)）；丢失它，预绑定静默失效，截获授权码的一方可用自己的密钥兑换。MUST 用例 `ProofBindingRoundTrips` 经读取与原子取出两条路径检查它。DPoP 服务端 nonce 无状态，不需要任何存储。

声明了 refresh token 消费处置（`ServerConfig.SetRefreshTokenConsumption`，见 [API 契约 · refresh token 的消费处置](./api-contracts.md#refresh-token-的消费处置)）时，自备的 `RefreshTokenStore` 还须往返 `RefreshToken.ConsumedTime` 与 `RefreshToken.RotatedTo`（内嵌 `models.RefreshTokenRotation`）：丢失前者，已消费的 refresh token 可被再次兑换；丢失后者，重放无法撤销其后签发的 refresh token。一次性由 `UpdateRefreshToken` 的版本比较裁决，同一 `expectedVersion` 的并发更新须恰一个成功，比较与写入须是一次原子操作（如带版本条件的 `UPDATE ... WHERE version = $n` 并以影响行数判定），不得先读版本再写。自契约套件 `3.0.0` 起，这两点由 MUST 用例检查（`ConsumedMarkRoundTrips`、`ConcurrentUpdateSucceedsOnce`），不再需要 `WithMay(true)`；MUST 级用例 `LifetimeUpdateRoundTrips` 检查新写入的记录与 `UpdateRefreshToken` 写回 `CreationTime` 与 `Lifetime`、`RemoveExpired` 按更新后的值判定（见下文旧记录迁移一节）。标记模式下已消费的记录保留到自身到期（`CreationTime + Lifetime`，滑动方式下为被兑换时延长后的寿命）、由宿主经 `RemoveExpired` 回收，同一授权的记录条数随寿命内的兑换次数增长，容量规划须按此估算。

**从主库读。** `RefreshTokenStore.GetRefreshToken` 须读到已提交的最新记录，无论是否轮换。`UpdateRefreshToken` 报告版本冲突后，核心立即重读该记录，决定并发的刷新是否成功：读到落后的副本时，仍有效的 token 可能被拒绝；副本落后多次写入时，刚被撤销的 token 还可能再换到一次 access token。重放撤销沿链读取时同样如此。

自备 client store 还须往返 `Client.InitiateLoginUri`（client 登记的登录发起端点，见 [API 契约 · 第三方发起登录](./api-contracts.md#第三方发起登录openid-connect-core-4)）：丢失它，`thirdpartylogin.Initiate` 对该 client 返回「未登记」错误，宿主无法再发起它的第三方登录。wicket 自带的 client 编解码（`storage.EncodeClient` / `DecodeClient`）已包含该字段。`RunClientRegistrationStoreSuite` 的夹具设非空 `InitiateLoginUri`，由逐字段比对 client 的 MUST 用例（`RegisterRoundTrip`、`UpdateWithExpectedRevision` 等）检出其丢失。

### 既有 refresh token 记录的迁移

自 v0.7.0 起（0.6.x 维护线自 v0.6.1 起），refresh token 签发时记下 `CreationTime` 与按 client 配置得出的 `Lifetime`，兑换时由核心判过期（见 [API 契约 · refresh token 寿命](./api-contracts.md#refresh-token-寿命)）。v0.7.0 之前、v0.6.1 以外的版本签发的记录 `CreationTime` 为零值、`Lifetime` 为 0（v0.5.0、v0.6.0 中按文档调用 `RemoveExpired` 会删除全部 refresh token，即由此而来）：

- 首次成功兑换时核心会补记：`CreationTime` 取当前时刻，`Lifetime` 按 client 当前配置算出，随本次兑换写回；兑换在请求校验阶段被拒（scope、resource、DPoP 绑定等）时不写回；签发 access token、ID token 的失败都发生在写回之前，不写回，记录仍为零值。
- 但 `RemoveExpired` 的判定式（`CreationTime + Lifetime` 早于 cutoff）把这类记录一律视为已过期。升级后宿主第一次调用 `RefreshTokenStore.RemoveExpired` 就会删除全部未补记的旧记录，持有者只能重新授权。

不想让旧 token 失效的宿主，在升级后第一次回收之前回填旧记录：`CreationTime` 设为回填时刻（或已知的签发时刻），`Lifetime` 按该记录 client 的配置设置（与签发时的算式一致）：

| client 配置 | `Lifetime` |
|------|------|
| 绝对方式（或滑动方式且 `SlidingRefreshTokenLifetime == 0`），`AbsoluteRefreshTokenLifetime > 0` | `AbsoluteRefreshTokenLifetime` |
| 滑动方式，`SlidingRefreshTokenLifetime > 0` 且 `AbsoluteRefreshTokenLifetime > 0` | `min(SlidingRefreshTokenLifetime, AbsoluteRefreshTokenLifetime)` |
| 滑动方式，`SlidingRefreshTokenLifetime > 0` 且 `AbsoluteRefreshTokenLifetime == 0`（不封顶） | `SlidingRefreshTokenLifetime` |
| 适用的寿命字段都为 0（不限） | `2147483647` |

用 wicket 的接口回填时，读出记录、改这两个字段，再以读到的 `Version` 调 `UpdateRefreshToken`。in-memory store 的记录随进程重启丢失，无需迁移。

外部适配器另须注意：

- 按 `CreationTime + Lifetime` 派生过期列（如 `expires_at`）的实现，回填时须连同派生列一起更新；零值记录派生出的过期时刻在公元 1 年，会被首次回收删除。SQL 实现可以按 `creation_time` 为零值筛出旧行，在一条 `UPDATE` 里同时写 `creation_time`、`lifetime` 与 `expires_at`。
- 滑动方式下每次成功兑换都会改写 `Lifetime`：`UpdateRefreshToken` 须写回 `CreationTime` 与 `Lifetime`，派生过期列须在更新时重算，不能只在插入时计算。`storagetest` 的 MUST 级用例 `LifetimeUpdateRoundTrips` 检查这一点，并检查新写入的记录读回的 `CreationTime` 与 `Lifetime`。
- `Lifetime` 最大为 `2147483647` 秒（约 68 年），派生列的时间类型须容得下 `CreationTime` 加上这个值。

### 释放资源

适配器持有的连接池在 `Root.Close()` 路径上释放：

```go
defer root.Close()
```

关停时先调用 `http.Server.Shutdown` 等请求处理完，再关闭容器：`Close` 不等待请求，关闭后再从容器或已打开的 scope 取服务会 panic（`godi.ErrProviderClosed`）。`Shutdown` 因超时返回时可能仍有请求在处理，此时关闭容器，这些请求会失败。

已开始的 CIBA 决定与 ping 通知是例外：`Close` 先等它们完成，最多 5 秒，再释放宿主注入的各个存储，因此多个存储共用一个连接池时，等待期间连接池仍可用。这不是 `Close` 的总时长，各单例依次关闭，适配器释放连接池也要时间。并发的第二次 `Close` 不等待，须等第一次返回后再退出进程。

其他实例与存储共用连接池时，连接池的 `Close` 须容忍重复调用。等待超过 5 秒后，`Close` 取消未完成的决定与通知，但不等它们真正结束就返回；此时关闭共用的连接池仍可能打断它们。

## PostgreSQL 适配器

`github.com/gonewx/wicket-pg` 是官方 PostgreSQL 适配器：十一个 store（基础的九个，加上 PAR 与动态 client 注册各一个）已全部实现并随发布版本分发，宿主无需阅读适配器源码即可按本节装配。

> **版本注意：** wicket-pg 各版本与 wicket、契约套件的对应：`v0.7.0` 要求 wicket v0.30.0，`v0.6.0` 要求 wicket v0.27.0（用于 wicket v0.27.0 至 v0.29.0），两者每个 store 的 `ConformsTo()` 都返回 `7.1.0`，适配器代码与数据库结构相同，从 `v0.6.0` 升级没有新迁移；`v0.5.0` 要求 wicket v0.15.0（套件 `6.0.0`，用于 wicket v0.15.0 至 v0.17.0）；`v0.4.0` 要求 wicket v0.10.0（套件 `4.0.0`，用于 wicket v0.10.0 至 v0.12.0）；`v0.2.x`、`v0.3.0` 要求 wicket v0.8.0（套件 `3.0.0`）；`v0.1.x` 只能与 wicket v0.1.x 组合，仍在 wicket v0.1.x 的宿主停留在 wicket-pg `v0.1.3`。契约套件为 `5.0.0` 的 wicket v0.13.0、v0.14.0 没有对应的适配器版本，从 v0.12.0 及以前升级的宿主直接升到 wicket v0.15.0 + wicket-pg v0.5.0。**`v0.5.0` 对应契约套件 `6.0.0`，不能用于契约套件为 `7.0.0` 的 wicket**（`v0.18.0` 起）：它没有该套件要求的新方法，编译即失败。wicket v0.18.0 至 v0.26.0 没有对应的适配器版本，使用 wicket-pg 的宿主从 v0.17.0 及以前直接升到 wicket v0.27.0 + wicket-pg v0.6.0，或 wicket v0.30.0 + wicket-pg v0.7.0。在 wicket v0.15.0 至 v0.17.0 上新安装用 `v0.5.0`。**从 wicket-pg v0.5.0 升级不能滚动发布**：须先停掉所有 v0.5.0 实例，再以 `migrations.Up` 应用迁移 `000008`，之后才启动 v0.6.0 或 v0.7.0；此后若仍有 v0.5.0 写入，那些行没有用户列，按用户撤销会漏掉它们，而且不报错。宿主还须调用 `ServerConfig.SetHandleStorage`，已有部署用 `storage.HandleStorageHashed`。回退到 v0.5.0 之前，先删除授权码、refresh token、reference token、设备码四张表中 `handle` 以 `wicketh1_` 开头的记录，持有者须重新授权；详见 [wicket-pg v0.6.0 发布说明](https://github.com/gonewx/wicket-pg/releases/tag/v0.6.0)。**从 wicket-pg v0.4.x 升级不能滚动发布**：须先停掉所有 v0.4.x 写入方，再以 `migrations.Up` 应用迁移 `000007`，之后才启动 v0.5.0（v0.4.x 只在 payload 中读写会话时间，v0.5.0 以新增的列为准，混跑会丢续期，设备流与 CIBA 的版本守卫也会被削弱），详见适配器仓 README「Upgrading from v0.4.x」。从 wicket-pg v0.1.x 升级须先停旧写入方并执行迁移 `000004`；wicket v0.1.x 签发的 refresh token 记录 `CreationTime` 为零值（见上文「既有 refresh token 记录的迁移」），回填前不要对其调用 `RefreshTokenStore.RemoveExpired`。步骤与回填配方见适配器仓 `docs/deployment-guide.md` 第六节。

### 安装

```bash
GOWORK=off go get github.com/gonewx/wicket-pg@v0.7.0
```

版本号以该仓 release 页的最新已发布版本为准。宿主需 Go 1.27 工具链（见「当前状态与前置条件」）。

### 执行迁移

适配器仓自备迁移（表所有权归适配器仓），宿主在启动序列中调用迁移入口。迁移幂等、不自动触发、不起后台 goroutine（AD-12）：

```go
import (
	"context"

	"github.com/gonewx/wicket-pg/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

pool, err := pgxpool.New(ctx, dsn)
if err != nil {
	// handle error
}

if err := migrations.Up(ctx, pool); err != nil {
	// handle error
}
```

需要回滚时调用 `migrations.Down(ctx, pool)`（回滚全部已应用的迁移版本）。

### 注入 store

基础的九个 store 构造器逐一注入（启用 PAR、动态 client 注册时另注入 `store.NewPushedAuthorizationRequestStore`、`store.NewClientRegistrationStore`），签名均为 `store.NewXxxStore(pool *pgxpool.Pool, logger *slog.Logger)`。连接池由宿主创建与管理，适配器不创建也不关闭；logger 传 `nil` 时回退 `slog.Default()`：

```go
import (
	"log/slog"

	"github.com/gonewx/wicket/di"
	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket-pg/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

var pool *pgxpool.Pool  // host-owned
var logger *slog.Logger // may be nil; falls back to slog.Default()

cfg := root.ServerConfig() // root 由 di.NewRoot() 得到

cfg.SetAuthorizationCodeStore(store.NewAuthorizationCodeStore(pool, logger))
cfg.SetRefreshTokenStore(store.NewRefreshTokenStore(pool, logger))
cfg.SetReferenceTokenStore(store.NewReferenceTokenStore(pool, logger))
cfg.SetUserConsentStore(store.NewUserConsentStore(pool, logger))
cfg.SetPersistedGrantStore(store.NewPersistedGrantStore(pool, logger))
cfg.SetDeviceFlowStore(store.NewDeviceFlowStore(pool, logger))
cfg.SetBackchannelAuthenticationRequestStore(store.NewBackchannelAuthenticationRequestStore(pool, logger))
cfg.SetSessionStore(store.NewSessionStore(pool, logger))
cfg.SetRecordStore(store.NewKeyRecordStore(pool, logger))
cfg.SetHandleStorage(storage.HandleStorageHashedOnly) // 全新部署；已有部署见「升级到散列存储键」
```

另须注入 `SetDistributedCache`（适配器不提供，见上文[注入 store](#注入-store)），否则 `Freeze()` panic。

每个 store 均暴露 `ConformsTo()` 版本凭证，可按下节方式校验；`v0.7.0` 的凭证等于 wicket v0.30.0 的 `storagetest.SuiteVersion`（`7.1.0`），其余版本的对应关系见本节开头的版本注意。过期数据的回收由宿主驱动（store 暴露显式回收入口，如 `RemoveExpired` / `DeleteExpired`），wicket 不自起后台任务（AD-12）。

更完整的快速开始见适配器仓 README（`github.com/gonewx/wicket-pg`），表结构与索引设计见该仓的 schema 设计记录（`docs/schema-design-record.md`）。

## 校验适配器合规性

适配器必须通过 wicket 的契约测试套件，并暴露版本凭证（AD-6）。装配时校验：

```go
if got := adapter.ConformsTo(); got != storagetest.SuiteVersion {
    log.Fatalf("适配器契约版本不匹配: 适配器=%s, wicket 要求=%s", got, storagetest.SuiteVersion)
}
```

client 注册存储的契约套件入口为 `storagetest.RunClientRegistrationStoreSuite(t, newStore, storagetest.WithMay(true))`，覆盖墓碑、修订号冲突与重试、并发注册与并发更新恰一次成功，以及 origin 查询精确匹配。

PAR 存储的契约套件入口为 `storagetest.RunPushedAuthorizationRequestStoreSuite(t, newStore, storagetest.WithMay(true))`，所有键经 `storage.PushedAuthorizationRequestKey` 求得，覆盖键形态、insert-only、只读取用不消费、并发取出恰一次、过期仍可读可取，以及按 `RetentionExpiration` 回收（`MUST/RemoveExpiredKeepsRecordsInRoundTrip`：入口期已过、保留期未过的记录不得回收）。

没有 `ConformsTo()` 的实现不是合规适配器——它可能连契约套件都没跑过，或者 `t.Skip()` 掉了一半用例。

## 存储契约要点

宿主一般不需要关心这些细节，但理解它们有助于判断适配器质量、以及排查换介质后的行为差异。完整定义见 AD-3。

**"不存在"与"故障"必须可区分。** store 在记录不存在时返回 `ErrNotFound` 哨兵，绝不返回 `(nil, nil)`。这条很要紧：若二者混为一谈，一次数据库网络抖动会被当成"凭证无效"，用户看到登录失败而日志里没有任何告警。client 读路径据此做存在性闸门，见上文「client 存在性闸门」。

**键列。** 至少容纳 64 个字符，按字节比较、区分大小写。不要假定键就是客户端持有的句柄，也不要从键推断内容。

**写入默认 insert-only。** 句柄碰撞返回 `ErrDuplicateHandle`。refresh token 轮换的重放防线依赖这个语义——若某个适配器实现成 upsert（如 Redis 的 `SET` 天然覆盖），防线会静默失效。

**并发更新需要版本号。** 读-改-写类更新携带 `expectedVersion`，冲突返回 `ErrVersionConflict`。宿主侧一般由 wicket 核心处理重试，不需要自己写循环；CIBA 的批准与拒绝用 `services.BackchannelAuthenticationDecisionService`，冲突同样由库处理。例外是宿主自己直接写入 CIBA 决定，须自行处理版本冲突，见 [API 契约 · CIBA 决定与 ping 通知](./api-contracts.md#ciba-决定与-ping-通知)。

**CIBA 请求。** 与 `BackchannelAuthenticationRequestStore` 有关的几点：

- **从主库读。** ping 模式的 client 收到通知后立即请求令牌。从落后的副本读取时，它可能短暂得到 `authorization_pending`，决定服务也可能读到旧状态。
- **通知令牌是凭据。** 记录中的 `ClientNotificationToken` 是明文，因为发送通知时需要原文。请求编号也是原文。按凭据保护这张表及其备份，不要把记录写入日志，过期后及时用 `RemoveExpired` 清理。`UserCode` 与 `RequestObject` 不再写入，始终为空；升级前的记录与备份中可能仍有。
- **收窄资源。** 直接写入部分同意的宿主须同时收窄 `RequestedResourceGaps`。空列表在兑换时表示不限定资源：资源全部失去 scope，而批准的 scope 中有属于其他 API 资源的，不得写入空列表，应拒绝该请求。决定服务会代为处理，见 [API 契约 · CIBA 决定与 ping 通知](./api-contracts.md#ciba-决定与-ping-通知)。

**会话从主库读。** `session.Store.GetSession` 须读到已提交的最新记录，不能读缓存或落后的副本。读到旧记录时，已删除的会话可能仍被当作有效。宿主删除会话后又用相同标识重建时，读到旧记录还会使新会话漏记 client，登出时不会通知它。适配器本身直接查询数据库时，以下两种部署仍可能读到旧记录，而适配器发现不了：数据库代理自动读写分离，把读请求分给副本；宿主自己在存储外面包了一层缓存或读写分离。请让会话的读取绕开它们。`Renewed` 不满一分钟时核心不调用 `TouchSession`，不能靠它的 `ErrSessionNotFound` 发现已删除的会话，也不能靠它延长记录的保存期限。

**超时由调用方决定。** 每个 store 方法首参为 `context.Context`，适配器不得自设超时覆盖。你在 HTTP handler 里设的 deadline 会一路传到数据库查询。

**过期判定在核心侧。** 适配器**不得**在查询里加 `expires_at > now()` 之类的过滤。理由是集群里数据库时钟与应用节点时钟会漂移，两处判定得出不同结论；统一在核心侧用注入的 `Clock` 判定才可控。

**一次性兑换靠原子取出。** 授权码兑换走 `AuthorizationCodeStore.TakeAuthorizationCode`：命中即删除并返回独立副本，未命中返回 `ErrNotFound`；同一句柄的并发取出恰一个成功，其余均得 `ErrNotFound`。适配器须在单条原子操作内完成"查找 + 删除"（如 `DELETE ... RETURNING`、Redis `GETDEL`），不得拆成先读后删两步。介质没有这类原语时（如 MySQL、Redis < 6.2），在事务内先 `SELECT ... FOR UPDATE` 再 `DELETE`，以影响行数 == 1 判定命中（Redis 则用 Lua 脚本完成查找加删除）；READ COMMITTED 下普通的先读后删不是原子的。取出不判过期，过期码照样取出（核心随后判过期并拒绝，码已作废）。token 端点先取出再做 client 绑定、过期、redirect_uri、PKCE 等全部授权码校验，所以校验失败的码也已作废。

**删除不存在的句柄返回 nil。** 全部单句柄删除（`RemoveAuthorizationCode`、`RemoveRefreshToken`、`RemoveReferenceToken`、`RemoveUserConsent`、`PersistedGrantStore.Remove`、`DeviceFlowStore.RemoveByDeviceCode`、`RemoveBackchannelAuthenticationRequest`）对不存在或已删除的句柄必须返回 nil；`RemoveReferenceTokens(subjectId, clientId)` 零匹配同样返回 nil；它按 `Token.GrantSubjectId()`（第一个 `sub` 声明）匹配用户，`subjectId` 为空时匹配该 client 下没有用户的令牌，这与下文各批量删除方法对空参数的处理不同。并发重复撤销时，后到的请求会删一个已不存在的句柄，若适配器报错，撤销端点会以服务器错误应答。

**refresh token 的空资源列表不是 nil。** `RefreshToken.AuthorizedResourceGaps` 为 nil 表示签发时没有授权步骤，刷新时可以指明任何允许的资源；非 nil 的空切片表示用户没有授权任何指明的资源，刷新时指明资源一律答 `invalid_target`。适配器须区分两者（如数组列用可空类型，nil 存为 `NULL`），把空切片读回为 nil 会放开这一限制，把 nil 读回为空切片会误拒指明资源的刷新。MUST 用例 `EmptyResourceRestrictionRoundTrips` 检查这两种情况。授权码与 CIBA 请求的 `RequestedResourceGaps` 不必区分，核心对两者同样处理。

**令牌的受众须往返。** `Token.Audiences` 须原样保存，值区分大小写。内省按它判断隔离资源（`RequireResourceGap`）：reference token 的记录丢失它时，隔离资源的全部 reference token 都会被判为不活跃，发给隔离资源的令牌则可能被共用 scope 的其他资源接受。随 refresh token 保存的 access token 有同样的字段，刷新会沿用它。MUST 用例 `AudiencesRoundTrip` 检查 reference token，`AccessTokenAudiencesRoundTrip` 检查 refresh token 中保存的 access token（保存与更新之后）。

**资源 store 须返回已停用的资源。** `ResourceStore.FindApiResourcesByName` 按名称返回资源，不论 `Enabled`，由调用方自行检查。滤去停用的资源，会使发给已停用隔离资源的令牌重新被共用 scope 的其他资源接受，而且没有提示。契约套件不检查这一点。

**按 client、按会话、按用户批量删除。** 以下方法返回删除条数，只有两个例外：`RemoveUserConsent` 与 `RemoveReferenceTokens` 是已有方法，只返回错误。

| 端口 | 按 `client_id` | 按会话标识 | 按用户 | 按用户加 client | 用户标识 |
|------|---------------|-----------|--------|----------------|---------|
| `AuthorizationCodeStore` | `RemoveAuthorizationCodesByClient` | `RemoveAuthorizationCodesBySession`（`SessionId` 字段） | `RemoveAuthorizationCodesBySubject` | `RemoveAuthorizationCodesBySubjectAndClient` | `AuthorizationCode.SubjectId()` |
| `RefreshTokenStore` | `RemoveRefreshTokensByClient` | `RemoveRefreshTokensBySession`（`SessionId` 字段）；`RemoveOnlineRefreshTokensBySession`（`SessionId` 字段，且 `AuthorizedScopes` 不含精确元素 `offline_access`） | `RemoveRefreshTokensBySubject` | `RemoveRefreshTokensBySubjectAndClient` | `RefreshToken.SubjectId()` |
| `ReferenceTokenStore` | `RemoveReferenceTokensByClient` | `RemoveReferenceTokensBySession`（`Token.SessionId()`，即 `sid` claim） | `RemoveReferenceTokensBySubject` | `RemoveReferenceTokens` | `Token.GrantSubjectId()`，不是 `Token.SubjectId()` |
| `UserConsentStore` | `RemoveUserConsentsByClient` | — | `RemoveUserConsentsBySubject` | `RemoveUserConsent` | `Consent.SubjectId` |
| `DeviceFlowStore` | — | `RemoveDeviceCodesBySession`（`DeviceCode.SessionId` 字段，批准时经 `UpdateByUserCode` 写入；按授权记录计数，设备码与用户码一并删除） | `RemoveDeviceCodesBySubject` | `RemoveDeviceCodesBySubjectAndClient` | `DeviceCode.SubjectId()`，通常在批准时经 `UpdateByUserCode` 写入 |
| `BackchannelAuthenticationRequestStore` | — | — | `RemoveBackchannelAuthenticationRequestsBySubject` | `RemoveBackchannelAuthenticationRequestsBySubjectAndClient` | `BackchannelAuthenticationRequest.GrantSubjectId()`，不是 `SubjectId` 字段；宿主可在批准时写入或更换 |

经 RFC 7592 删除 client 时，核心在删除注册记录之后依次调用四个按 client 删除与 `PersistedGrantStore.RemoveAll`（只设 `ClientId` 的过滤器，适配器须按此过滤形态删除）；任一失败都不回滚注册删除，删除请求回 500，宿主以同一组 store 构造 `services/impl.NewClientGrantRevoker(...)` 再调 `Revoke(ctx, clientId)` 重试，已完成的删除重复执行无害。

声明了会话主体变化时撤销原会话授权（`ServerConfig.SetRevokeGrantsOnSessionSubjectChange`，见 [API 契约 · 会话主体变化时撤销原会话授权](./api-contracts.md#会话主体变化时撤销原会话授权)）时，核心在登录请求里调用四个按会话删除与 `PersistedGrantStore.RemoveAll`（`SessionId` 过滤），这些方法因此处在登录路径上，宜走索引。

声明了登出时撤销在线 refresh token（`ServerConfig.SetRevokeOnlineRefreshTokensOnLogout`，或开启高安全档位，见 [API 契约 · 登出时撤销在线 refresh token](./api-contracts.md#登出时撤销在线-refresh-token)）时，核心在浏览器加载 end-session 回调时调用 `RefreshTokenStore.RemoveOnlineRefreshTokensBySession`。它只删 `AuthorizedScopes` 不含精确元素 `offline_access` 的记录：含 `offline_access` 的保留，`offline_access_extended` 这类只含该文本的 scope 不算离线，须按数组元素精确比较，不得做子串匹配（如 SQL 的 `LIKE '%offline_access%'`）。

删零条返回 `(0, nil)`，不算错误；参数为空串时不匹配任何记录、返回 `(0, nil)`，不得清掉"字段为空"的记录。不支持事务的介质可以部分完成，但必须返回错误。适配器须把 `client_id`、用户标识与会话标识存成可见、可索引的列，不得只藏在序列化载荷里——否则批量删除只能全表扫描并逐条反序列化。`PersistedGrantStore` 继续用 `RemoveAll` 的 `SubjectId` / `ClientId` / `SessionId` 过滤，同时设置的条件须全部满足。

**按用户删除的匹配规则。** 用户标识与 `client_id` 都逐字节精确比较，不得忽略大小写或尾随空格、按前缀或通配符匹配；没有用户的记录（client credentials 的 reference token、未批准的设备码、没有主体的 CIBA 请求）永不匹配。是否过期、是否已标记消费、是否带会话标识，以及 CIBA 请求的状态（pending、approved、denied、consumed）都不影响匹配。返回 nil 错误表示调用开始前已写入的匹配记录全部删除，此后对它们的取出或更新得 `ErrNotFound`，不得重建记录；取出与删除并发时，一条记录只由其中一方得到。CIBA 请求的更新与删除并发时，若记录在更新前后都匹配本次删除，无论先后，两者都返回后记录必须不存在；更新改变了用户时，以删除执行时是否匹配为准。

**按用户删除 refresh token 应与续期可串行化（SHOULD）。** `RemoveRefreshTokensBySubject` 与 `RemoveRefreshTokensBySubjectAndClient` 应与同一用户的 `StoreRefreshToken`、`UpdateRefreshToken`、`RemoveRefreshToken` 可串行化，即效果等同于逐个执行。轮换先写入后继、再更新旧记录；只看得到语句开始时数据的删除，可能漏掉执行期间写入的后继。核心会重复删除，直到连续两轮为 0（最多 8 轮），但这只缩小窗口。契约套件无法对任意介质验证这一条，不满足的适配器须在自己的文档写明后果，见「升级到契约套件 7.0.0（v0.18.0）」第 6 项。

撤销一个用户的授权时（`services.PersistedGrantService.RemoveAllGrantsAsync`，见 [API 契约 · 按用户撤销授权](./api-contracts.md#按用户撤销授权)），核心依次调用上表按用户或按用户加 client 的方法与 `PersistedGrantStore.RemoveAll`。

## 每个请求的存储调用

下表用于估算每次查询都访问远程库时的开销。条件：v0.28.0，注入了 client store，client 用共享 secret，令牌为 JWT，scope 含 `offline_access`（`client_credentials` 除外），refresh token 不轮换，用户没有让服务器记住同意，记录全部命中，句柄存储为 `HandleStorageHashedOnly`。只计宿主注入的 store 与分布式缓存，不计宿主自己的 cookie handler 与 `ProfileService` 的查询。交互页面的调用包含在内。

| 流程 | 存储调用 | 合计 | 开启服务端会话时另加 |
|---|---|---|---|
| 从授权请求经登录页、同意页到拿到授权码 | client 5、同意记录 1、授权码 1 | 7 | 会话 6：建 1、读 4、登记 client 1 |
| 同上，已登录、需要同意 | client 4、同意记录 1、授权码 1 | 6 | 会话 5：读 4、登记 client 1 |
| 同上，已登录、不需要同意（`RequireConsent=false`） | client 1、授权码 1 | 2 | 会话 2：读 1、登记 client 1 |
| 推送授权请求（PAR） | client 2、PAR 1 | 3 | 无 |
| 用 PAR 的 `request_uri` 授权，已登录、不需要同意 | client 2、PAR 2、授权码 1 | 5 | 会话 2：读 1、登记 client 1 |
| 兑换授权码 | client 3、授权码 1、refresh token 1、签名凭据 1 | 6 | 无 |
| 刷新 | client 1、refresh token 2、签名凭据 1 | 4 | 无 |
| `client_credentials` | client 1、签名凭据 1 | 2 | 无 |
| userinfo、内省 | client 2、验证密钥 1 | 3 | 会话 2：读 1、更新活动时间 1 |
| 撤销 refresh token | client 1、refresh token 2、reference token 1；不带 `token_type_hint` 时 reference token 2 | 4；不带 `token_type_hint` 时 5 | 无 |
| 发起设备授权 | client 1、设备流 2 | 3 | 无 |
| 设备验证页：查看 / 批准 | client 1、设备流 1 / client 1、设备流 2 | 2 / 3 | 批准时会话 3：读 2、登记 client 1 |
| 设备码轮询 | client 1、设备流 1、缓存 2；第二次起 client 2 | 4；第二次起 5 | 无 |
| 兑换设备码（已轮询过） | client 4、设备流 2、缓存 2、refresh token 1、签名凭据 1 | 10 | 无 |
| CIBA：发起 / 轮询 / 批准 | client 1、请求 1 / client 1、请求 2 / 请求 2 | 2 / 3 / 2 | 无 |
| 兑换 CIBA 请求 | client 2、请求 2、refresh token 1、签名凭据 1 | 6 | 无 |
| discovery / JWKS | 签名凭据 2、验证密钥 1 / 验证密钥 1 | 3 / 1 | 无 |
| end-session 加登出页 | client 2、验证密钥 1 | 3 | 会话 2：读 2 |
| 登出回调（只在开启服务端会话时有） | 每个经 back-channel 通知的 client：client 3、签名凭据 1 | 每个 4 | 会话 2：读 2 |

- **v0.29.0 起会话的写入更少**：会话记录里已有该 client 时不再登记，上表的“登记 client 1”只在首次登录到该 client 时发生；userinfo 与内省的“更新活动时间 1”在 `Renewed` 不满一分钟时省去。其余次数不变。
- **改用 reference token**（`AccessTokenType=Reference`）：每次签发多写一次 `ReferenceTokenStore`；`client_credentials` 因为不再签名，合计不变。userinfo 与内省改为读 `ReferenceTokenStore`，不读验证密钥，合计不变。
- **其他句柄存储方式**：命中散列键的读取次数不变。未命中时，`HandleStorageHashedOnly` 查 1 次，`HandleStorageRaw` 查 2 次，`HandleStorageHashed` 查 3 次；后两种方式按句柄删除时都删 2 次。因此撤销一个不存在的令牌合计为 3、5、7 次；发起设备授权时要确认 user code 未被占用，合计为 3、4、5 次。
- **读得最多的是 client store。** wicket 每次都重新读取，不跨请求缓存。需要时可在自己的 store 里缓存，缓存的 store 仍须实现 `storage.ClientOriginLookup`。代价是停用或删除 client、更换 secret、移除回调地址，都要等各实例的缓存过期或被清除才生效，过期时间应取短。注册存储的 `FindClientRegistration` 不要缓存。

## 升级到散列存储键

授权码、refresh token、reference token、设备码与 user code 交给存储的是[句柄的存储键](./api-contracts.md#句柄的存储键)，不再是句柄本身。端口与契约套件不变，适配器无须改动，只需键列满足「存储契约要点」的要求。v0.25.0 及更早的版本只认原文键，所以已有部署要按下面的顺序选档。

### 升级顺序

| 部署情况 | 做法 |
|---|---|
| 全新部署，存储中没有任何授权记录 | 直接 `HandleStorageHashedOnly` |
| 已有部署，滚动升级，**包括只有一个副本的滚动发布** | 先全部设为 `HandleStorageRaw` 发布；没有旧版实例后改为 `HandleStorageHashed` 再发布一次 |
| 已有部署，能先停掉全部旧实例再启动新版 | 直接 `HandleStorageHashed` |
| 以上完成且满足「改为只认散列」的四条 | 可改为 `HandleStorageHashedOnly` |

单副本的滚动发布也会让新旧实例短暂并存，不能跳过第一步。`HandleStorageRaw` 不得与 `HandleStorageHashedOnly` 同时在线：后者找不到前者写入的记录。

旧版实例不得与 `HandleStorageHashed` 同时在线。除了用户掉线，还有三个安全后果：

- **撤销会漏。** 旧版查不到散列键的 token，撤销请求照样答 200，而 token 仍然有效，事后也不会自动补上。
- **存储里的键变成凭据。** 旧版把提交的值直接当键查，散列键对它就等于有效句柄。
- **重用检测会漏。** 旧版找不到散列键的旧记录，已消费的 refresh token 再次出示时只被拒绝，后继不会被撤销。

设备码轮询节流的缓存键也变了，新旧版本各记各的：两者并存期间可能不答 `slow_down`，旧版下线后恢复。

### 回退

- 从 `HandleStorageHashed` 退回 `HandleStorageRaw` 是安全的，两种记录都能用。
- 退回 v0.25.0 或更早：先切到 `HandleStorageRaw`，再删除键以 `wicketh1_` 开头的全部记录，然后才启动旧版。受影响的用户须重新登录。不删就会出现上面三个后果。

### 改为只认散列

`HandleStorageHashed` 可以一直用下去。满足以下各条后，可以改为 `HandleStorageHashedOnly`，省去对原文键的查找：

1. 没有任何实例还在写原文：旧版与设为 `HandleStorageRaw` 的实例都已下线。
2. 从最后一个写原文的实例下线算起，已过各 client 中最长的 `AuthorizationCodeLifetime` 与 `DeviceCodeLifetime`（只为缩短等待，仍以第 3 条的计数为准）。
3. 四种存储中，键不以 `wicketh1_` 开头的记录数为 0。先调用各存储的 `RemoveExpired`，或只数未过期的记录，否则过期未清的旧行会让计数一直不为 0。
4. 未过期的 refresh token 中，不再有原文形式的 `RotatedTo`。只看键不够：旧句柄的键已是散列、链接仍是原文时，重用检测找得到旧记录，却走不到后继。

按原文键找到旧记录时，每个容器对每种句柄每小时至多记一条 INFO `Grant stored under its unhashed handle was used`。没有这条日志只作旁证：长期不用的 token 不会产生日志。寿命不限的 refresh token 不会自己消失，须迁移或撤销。

### 迁移旧记录（可选）

**迁移前先确认三件事。**

1. **没有实例还在写原文**：旧版与设为 `HandleStorageRaw` 的实例都已下线。
2. **每条记录的改键是一个原子操作**，如下面的单条 `UPDATE`。先删后插、先插后删，或读出后再写入都不行：句柄会短暂不可用，此时的撤销会漏，同一个授权码可能兑换两次。介质做不到时，停止全部请求再迁移。
3. **按用户、会话、client 撤销时，适配器用单条语句直接按这些字段删除**，如 `DELETE FROM refresh_tokens WHERE subject_id = $1`。先选出键或行再删的写法（包括带 `LIMIT` 或 `FOR UPDATE` 的子查询、按 `ctid` 分批、逐条按句柄删）会漏掉正在迁移的记录：撤销不报错，token 却仍有效。适配器做不到或不清楚时，迁移期间暂停这类撤销，或迁移结束后重做一次。

三条都满足时可以不停请求。

表名、列名、过期列按各适配器调整。需要 PostgreSQL 11 或更高（内置 `sha256`）。先改键：

```sql
UPDATE refresh_tokens
SET handle = 'wicketh1_' || translate(rtrim(encode(sha256(convert_to(
    'wicket.handle.v1:refresh_token:' || handle, 'UTF8')), 'base64'), '='), '+/', '-_')
WHERE handle NOT LIKE 'wicketh1\_%';
```

- 授权码与 reference token 把 `refresh_token` 换成 `authorization_code` 与 `reference_token`。设备流记录几分钟就过期，不迁移；user code 可能带密钥，SQL 也算不出。
- 可重复执行。版本列不得改动。
- 大表分批：在 `WHERE` 中再加主键范围，或用带 `LIMIT` 的子查询选出一批，每批单独提交，直到影响 0 行。
- 其他数据库用程序计算（`storage.HandleKey`），但每条改键必须是单个原子操作。

**键全部改完之后，才改已消费记录的 `RotatedTo`**：散列形式的链接找不到仍以原文为键的后继。此时重放旧 token，后继不会被撤销，而旧记录的链接随即清掉，事后补迁键也找不回后继：这次漏检是永久的，后继一直可用到到期或另行撤销。下面的语句因此跳过后继仍在原文键下的行。只改键、不改链接时，`HandleStorageHashed` 与 `HandleStorageRaw` 都仍能沿链撤销，所以这一步可以推迟到改为只认散列之前。记录存在 `jsonb` 列里时：

```sql
UPDATE refresh_tokens r
SET data = jsonb_set(data, '{RotatedTo}', to_jsonb('wicketh1_' || translate(rtrim(encode(sha256(convert_to(
    'wicket.handle.v1:refresh_token:' || (data->>'RotatedTo'), 'UTF8')), 'base64'), '='), '+/', '-_')))
WHERE data->>'RotatedTo' <> '' AND data->>'RotatedTo' NOT LIKE 'wicketh1\_%'
  AND NOT EXISTS (SELECT 1 FROM refresh_tokens s WHERE s.handle = r.data->>'RotatedTo');
```

- 可重复执行。有行被跳过时，迁完键后重跑一遍即可补上。影响 0 行不等于没有剩余，剩下的可能都被跳过了，要看下面的统计。
- 后继已删除的链接照常改写。不要把条件写成「后继的散列键已存在才改」，否则这种链接永远改不了，统计也不会归零。

序列化数据是不透明的字节或已加密时，SQL 改不了，须写程序：读出；按链接中的原文键直接查表或适配器，查得到后继就跳过，等它的键迁完再处理（不要用从容器取得的存储查，它会连散列键一起找，结果每条都被跳过）；查不到才改链接，以版本号为条件写回，冲突则重读。

wicket-pg 属于这种情况：它把记录正文以 base64 存在 `jsonb` 里，上面改链接的语句影响 0 行，下面统计的 `links` 也总是 0，**这不表示没有剩余**。使用 wicket-pg 而没有用程序改写链接的宿主，留在 `HandleStorageHashed`。

统计剩余的原文：

```sql
SELECT count(*) FILTER (WHERE handle NOT LIKE 'wicketh1\_%') AS keys,
       count(*) FILTER (WHERE data->>'RotatedTo' <> '' AND data->>'RotatedTo' NOT LIKE 'wicketh1\_%') AS links
FROM refresh_tokens
WHERE expires_at IS NULL OR expires_at > now();
```

`keys` 与 `links` 都为 0，才是没有剩余。任一不为 0 时，先重跑改键的语句，再重跑改链接的语句。`keys` 为 0 时也要先重跑改键：统计不含已过期的记录，而后继已过期、键仍是原文时，指向它的链接同样会被跳过。

升级前的备份仍含原文，应按其中 token 的最长寿命保管或销毁。

## 升级到契约套件 7.1.0（v0.27.0）

`storagetest`、`sessiontest`、`keymgmttest` 由 `7.0.0` 升至 `7.1.0`。端口接口没有变化；三套件都增加了必跑用例，检查丢失后会放宽判断、漏掉撤销或影响密钥轮换的字段。

适配器逐项清单：

1. **字段完整往返。** 见下表。
2. **区分空列表与 nil。** 只有 `RefreshToken.AuthorizedResourceGaps` 需要：空表示不许任何资源，nil 表示没有记录限制，两者都须原样读回，互相改成对方都会被必跑用例拒绝。数组列须允许 `NULL`：设为 `NOT NULL` 的列会把 nil 存成空列表，带 `resource` 的刷新会被误拒。
3. **并发更新。** 用例现在重复至少 200 轮，视延迟约需几秒到几十秒。请在 CI 中加 `-race`；一次通过不能证明没有竞态。序列化失败（SQLSTATE 40001，提交事务时也会报）按隔离级别处理：
   - `REPEATABLE READ`：带版本条件的更新遇到 40001，说明同一行已被并发事务改过，可以转成 `storage.ErrVersionConflict`。删除与取出遇到 40001 时，在存储内重试整个事务。
   - `SERIALIZABLE`：所有写操作（含插入、取出与删除）都可能因为别的行报 40001，这时记录的版本并没有变。须先在存储内重试整个事务，重试后版本确实不符，才返回 `storage.ErrVersionConflict`。直接转换会误报冲突，一次性 refresh token 会被当作已经兑换，用户须重新登录。
   - 重试次数用完仍失败的，原样返回错误，不要包成 `ErrVersionConflict` 或 `ErrNotFound`。
4. **旧记录。** 适配器以前丢过下表字段的，修正后须删除受影响的授权记录，或等其过期；密钥记录须停用并轮换，client 注册由宿主补回。
5. **`ConformsTo()` 改返回 `7.1.0`**，session 与 keymgmt 的 store 也一样。`replaytest` 不变。

比较规则：时间为整秒，以 `Equal` 比较；scope、资源、受众与声明不计次序；除第 2 项外不区分空与 nil；声明比较类型、JSON 值与 `Issuer`，不比较 `ValueType` 与 `OriginalIssuer`。声明的 `Issuer` 须与其他字段一起保存并原样读回；读回时用默认值重建声明，会把外部登录方给的声明变成本地声明，可能放宽宿主的权限判断。按次序比较的只有 client 的各个列表，以及可选用例 `ScopesAndTimesRoundTrip` 中同意记录的 scope，两者以前就是如此。

新增与由可选改为必跑的用例：

| 用例 | 检查什么 | 不通过意味着 | 常见原因 |
|---|---|---|---|
| 授权码 `AuthorizationRestrictionsRoundTrip` | PKCE challenge 与方法、请求的资源、会话 | 不带 verifier 也能兑换；令牌对多余的资源有效；按会话撤销漏掉令牌 | 按字段映射列时漏列 |
| 授权码、设备码、CIBA `ClaimIssuersRoundTrip` | 主体中每个声明的 `Issuer`，写入与更新之后，读取与取出 | 宿主按声明来源做的判断出错，权限可能放宽 | 只存类型与值，读回时重建声明 |
| refresh token `GrantRoundTrips` | 主体、会话、client、已授权的 scope 与资源，写入与更新之后 | 停用的用户仍能刷新；已撤回的 scope 仍能换出；按会话撤销漏掉令牌 | `UPDATE` 语句漏写列 |
| refresh token `EmptyResourceRestrictionRoundTrips` | 空资源列表读回仍为空，nil 读回仍为 nil，写入与更新之后 | 空变成 nil：刷新时可以指明用户没有授权的资源；nil 变成空：带 `resource` 的刷新被误拒 | 空数组存成 `NULL`；JSON 用了 `omitempty`；列设为 `NOT NULL` |
| refresh token `LifetimeUpdateRoundTrips` | 创建时间与寿命，写入与更新之后；按更新后的值回收 | 过期的 refresh token 又能使用；有效的记录被回收 | 派生的过期列只在插入时计算 |
| refresh token `AccessTokenAudiencesRoundTrip` | 每个内嵌 access token 的受众 | 刷新后的令牌没有 `aud` | 只保存了默认项；自定义结构漏字段 |
| refresh token `AccessTokenClaimsRoundTrip` | 每个内嵌 access token 的声明（含 `Issuer`）、`Type`、`Confirmation` | 刷新后的令牌失去密钥绑定，或由引用形式变成自包含形式、无法撤销；丢失 `Issuer` 时，宿主 `ClaimsService` 补充的声明在刷新后消失 | 自定义结构漏字段；声明值存成文本 |
| refresh token `ConcurrentUpdateSucceedsOnce` | 同一版本的并发更新恰一个成功，其余为 `ErrVersionConflict` | 同一个 refresh token 可以兑换两次 | 先读版本再写；40001 没有处理 |
| reference token `ClaimsRoundTrip` | 声明（含 `Issuer`），含多个同名声明与对象形式的 `cnf` | 绑定密钥的令牌可当普通 Bearer 使用；停用用户的令牌仍有效 | 对象存成字符串；同名声明只留一个 |
| reference token `AudiencesRoundTrip` | 受众 | 隔离资源的令牌被其他资源接受，或全部被判为不活跃 | 漏列 |
| CIBA `ExpirationAndResourcesRoundTrip` | 过期时间与资源，写入与更新之后 | 请求永不过期；令牌对全部资源有效 | 批准时的 `UPDATE` 漏写列 |
| 用户同意 `ExpirationRoundTrips` | 过期时间，含 nil 与覆盖写，读取与列出 | 过期的同意不再询问用户 | 覆盖写时没有更新过期列 |
| client 注册 `RegisterRoundTrip`、`UpdateWithExpectedRevision` | client 的全部字段 | 停用的 client 恢复可用；同意、证书绑定、请求对象等要求失效 | 没有使用 `storage.EncodeClient`；列比模型少 |
| 密钥 `RecordRoundTrips` | 全部字段，经历四种阶段，`Get` 与 `List` | 签名密钥不再轮换；公钥从不退役；已停用的泄露密钥继续签名 | `UPDATE` 漏写阶段或时间；零值时间与 `NULL` 转换有误 |
| 会话 `RecordRoundTrips` | 全部字段，创建与更新之后，读取与列出 | 会话永不过期；按用户登出漏掉会话 | `UpdateSession` 只写部分列 |

可选用例（`WithMay(true)`）新增 `ReturnedCopyIsolated`、`EveryFilterCombinationMatchesExactly`、`RemainingFieldsRoundTrip`、`LargeIntegerClaimsRoundTrip`，建议全部通过；没有通过的，在适配器文档中写明。

从 `6.0.0` 升级时，先完成下一节的全部步骤，再做以上各项，不必单独发布 `7.0.0` 的版本。

宿主按相等比较 `ConformsTo()` 的，比较值变为 `7.1.0`。适配器发布对应版本之前，请留在当前使用的 wicket 版本。wicket-pg 自 `v0.6.0` 起返回 `7.1.0`；使用 `v0.5.0` 的，最高为 wicket `v0.17.0`，升级须停机（见「PostgreSQL 适配器」节的版本注意）。

## 升级到契约套件 7.0.0（v0.18.0）

本版本做端口契约的第六次统一升版：`storagetest`、`sessiontest`、`keymgmttest` 三套 lockstep 由 `6.0.0` 升至 `7.0.0`。判定依据是六个存储端口共新增 10 个方法（改了既有接口），`RemoveReferenceTokens` 的匹配规则也有变化，属大版本；`sessiontest` 与 `keymgmttest` 没有用例变化，只因 lockstep 同步，宿主仍只比一个数。只实现旧端口的适配器与本版本编译即失败。wicket 本身不检查 `ConformsTo()`；按相等比较 `ConformsTo()` 与 `SuiteVersion` 的宿主，会在自己的装配校验中拒绝仍返回 `6.0.0` 的适配器。

**旧记录的用户列必须回填。** 用户列为空的旧行不会被按用户删除命中，而删除仍返回 nil：撤销会漏掉它们，不会有任何报错。见第 4 项。

适配器逐项清单：

1. **实现 10 个新方法。** `RemoveAuthorizationCodesBySubject`、`RemoveAuthorizationCodesBySubjectAndClient`、`RemoveDeviceCodesBySubject`、`RemoveDeviceCodesBySubjectAndClient`、`RemoveBackchannelAuthenticationRequestsBySubject`、`RemoveBackchannelAuthenticationRequestsBySubjectAndClient`、`RemoveRefreshTokensBySubject`、`RemoveRefreshTokensBySubjectAndClient`、`RemoveReferenceTokensBySubject`、`RemoveUserConsentsBySubject`。语义见「按 client、按会话、按用户批量删除」。任一参数为空时须在访问介质之前返回 `(0, nil)`。PostgreSQL 形态的示意：

   ```sql
   DELETE FROM refresh_tokens WHERE subject_id = $1;
   DELETE FROM refresh_tokens WHERE subject_id = $1 AND client_id = $2;
   ```

   MUST 用例 `RemoveBySubjectIsolated`、`RemoveBySubjectAndClientIsolated`、`SubjectMatchIsExact`、`ClientMatchIsExact` 检查以上语义，后两个用只差大小写、尾随空格、前缀或通配符的用户标识与 `client_id`；`ScopedRemoveEmptyArgumentMatchesNothing` 与 `NoBackgroundGoroutinesScopedRemoval` 也调用新方法。CIBA 请求另有 MUST 用例 `RemoveBySubjectUsesPrincipal`：只按主体的第一个 `sub` 匹配，不看 `SubjectId` 字段，更新时更换了用户的按新用户匹配；以及 MAY 用例 `UpdateDoesNotRestoreRemoved`：更新与按用户删除并发时不得重建已删除的记录。授权码与设备流另有 MAY 用例 `TakeAndRemoveBySubjectExclusive`：取出与按用户删除并发时，一条记录只能被其中一方得到（取出成功数加删除条数为 1）。这两个 MAY 用例只能查出运行时撞上的竞争，原子性仍由适配器自己负责，不得先查后删并按查到的条数计数。
2. **用户标识列。** 授权码、设备码、refresh token 用模型的 `SubjectId()` 填充；reference token 用 `Token.GrantSubjectId()`，不要用 `Token.SubjectId()`——后者在令牌带多个 `sub` 声明时返回空串。已有的 `RemoveReferenceTokens` 改查同一列（单个 `sub` 或没有 `sub` 的令牌行为不变），MUST 用例 `RemoveBySubjectUsesFirstSubject` 对两个方法都做检查。设备码须在 `UpdateByUserCode` 时更新该列。CIBA 请求用 `BackchannelAuthenticationRequest.GrantSubjectId()` 填充，`StoreBackchannelAuthenticationRequest` 与每次 `UpdateBackchannelAuthenticationRequest` 都要写该列；**已有一列存 `SubjectId` 字段的不能拿来匹配**，它通常是客户端发来的 `login_hint`，不是用户标识。CIBA 的更新须是带版本条件的单条 `UPDATE`，不得用 upsert，否则会重建已删除的记录。同意表本来就以用户加 client 为键。
3. **索引与比较规则。** 建 `(subject_id, client_id)` 复合索引，两种范围都能用。两列都必须逐字节比较：只差大小写或尾随空格的值是不同的值。只选用区分大小写的规则不一定够，它可能仍忽略尾随空格或把不同的字节序列视为相等；须选用能保证逐字节比较的列类型或比较规则，并对照所用数据库的文档确认，MUST 用例 `SubjectMatchIsExact` 与 `ClientMatchIsExact` 会检查。
4. **回填旧数据。** 上线新方法之前，从载荷回填 refresh token 与 reference token 的用户列。已有用户列但按 `Token.SubjectId()` 填写的，带多个 `sub` 的行为空值，也要回填。做不到时删除这些旧行，让用户重新登录。授权码和设备码寿命短，也可以等全部过期。CIBA 请求从载荷的 `Subject` 回填，也可以等旧请求全部过期。
5. **滚动升级。** 旧版本实例仍会写入空的用户列，须在旧实例全部停止之后再做最后一次回填；CIBA 请求也可以改为再等一个最长请求寿命。未处理的旧行会被漏删，且不报错。
6. **按用户删除 refresh token 的隔离（SHOULD）。** 让它与同一用户的写入、更新、单条删除可串行化，例如这几个操作都在事务内先取同一个按用户的锁；只把删除放进事务通常不够。做不到时，须在适配器文档写明：宿主声明 `RefreshTokenRemovedOnRedemption` 时，与撤销同时进行的续期可能留下一个已交付的 refresh token；改用 `RefreshTokenMarkedOnRedemption` 可以避开。
7. **`PersistedGrantStore.RemoveAll`。** 端口不变。新增 MUST 用例 `RemoveAllBySubjectAndClient`（同时设 `SubjectId` 与 `ClientId` 时，只差其中一项的记录都保留）、`SubjectMatchIsExact` 与 `ClientMatchIsExact`，漏掉一个条件、忽略大小写或忽略尾随空格的实现会被拒。这些要求写在 `RemoveAll` 的端口注释里。
8. **`ErrNotFound` 只表示记录不存在。** CIBA 请求的更新得到 `ErrNotFound` 时，令牌端点现在答 `invalid_grant`，不再答 500。连接失败、超时等故障须原样返回，不得包成 `ErrNotFound`，否则故障会被答成 `invalid_grant`。
9. **`session` / `keymgmt`：无用例变化。** 对应实现无须改动。
10. **`ConformsTo()` 改返回 `7.0.0`。** 通过 7.0.0 套件后，每个 `storage` / `session` / `keymgmt` store 类型都改返回 `7.0.0`。已按本套件较早的未发布提交开发的适配器，须补上 CIBA 请求的两个方法后重新跑套件。
11. **`replaytest` 不变。** 重放登记适配器继续返回 `replaytest.SuiteVersion`（`1.0.0`），宿主对它单独比较。

宿主侧（不涉及适配器）：

- 按相等比较 `ConformsTo()` 的宿主，比较值随 `storagetest.SuiteVersion` 变为 `7.0.0`；在适配器仓发布对应版本前，须暂留在与其凭证相符的 wicket 版本。
- 自行包装 store 的宿主（例如加指标、审计的装饰器）须补上新方法的转发；内嵌端口接口的包装无须改动即可编译，但要确认其指标或审计逻辑覆盖新方法。
- `RemoveAllGrantsAsync` 现在真的撤销令牌，`services/impl.NewPersistedGrantService` 的参数也变了，见 [API 契约 · 按用户撤销授权](./api-contracts.md#按用户撤销授权)与 `CHANGELOG.md` 的 `[0.18.0]`。
- 自定义 `BackchannelAuthenticationUserValidator` 须给出带 `sub` 的主体，或由宿主在批准时写入，否则兑换答 `invalid_grant`。v0.18.0 与 v0.19.0 中，使用默认校验器且 hint 不等于用户标识的宿主（包括以 `id_token_hint` 发起），须替换校验器，或在批准时写入正确的 `Subject`，否则按真实用户撤销不到，`IsActive` 也认不出用户；之后的版本中，默认校验器只接受验证过的 `id_token_hint`，见 [API 契约 · CIBA 认证请求的提示](./api-contracts.md#ciba-认证请求的提示)。
- `ProfileService.IsActive` 会以新的 caller `BackchannelAuthenticationValidation` 被调用；查询用户库失败时须置为 false。扩展授权（caller `ExtensionGrantValidation`）现在收到扩展授权结果的主体。
- 批准或拒绝 CIBA 请求得到 `ErrNotFound` 时，视为请求已不存在，不得重新创建。
- 曾经允许没有 `sub` 的 CIBA 请求兑换的宿主，须清理由此签发的 refresh token：它们没有主体，续期时跳过用户有效性检查，也不能按用户撤销，升级不会使其失效。用 `RefreshTokenStore.RemoveRefreshTokensByClient` 按 client 删除，该 client 的所有用户都须重新授权；能直接查询存储的，可以只删用户列为空的行。

## 升级到契约套件 6.0.0（v0.15.0）

本版本做端口契约的第五次统一升版：`storagetest`、`sessiontest`、`keymgmttest` 三套 lockstep 由 `5.0.0` 升至 `6.0.0`。判定依据是 `session.Store` 端口新增方法 `RenewSession` 与 `TouchSession`（改了既有接口），`sessiontest` 也新增了 MUST 用例，属大版本；`storagetest` 与 `keymgmttest` 没有用例变化，只因 lockstep 同步，宿主仍只比一个数。只实现旧 `session.Store` 的适配器与本版本编译即失败（缺少 `RenewSession`、`TouchSession`）。wicket 本身不检查 `ConformsTo()`；按相等比较 `ConformsTo()` 与 `SuiteVersion` 的宿主，会在自己的装配校验中拒绝仍返回 `5.0.0` 的适配器。

适配器逐项清单：

1. **`session.Store.RenewSession`。** `RenewSession(ctx, sessionID, renewed, expires) (*Record, error)` 在存储锁或事务内只把记录的 `Renewed`、`Expires` 置为参数值，其余字段（`SubjectID`、`DisplayName`、`Created`、`ClientIDs` 及按主体的索引）保持存储中的当前值，返回续期后记录的副本（不与存储共享底层数组）；不判过期，过期记录同样续期；记录不存在返回 `(nil, ErrSessionNotFound)`，不新建记录。须是一次原子操作，不得实现成先读出整条记录、改时间后整条写回（那样会覆盖读出与写回之间经 `AddClientID` 并发追加的 client，登出时漏通知该 RP）：如 SQL 的 `UPDATE sessions SET renewed = $2, expires = $3 WHERE id = $1 RETURNING ...`，按影响行数为 0 判定不存在；client id 存在独立的子表时，在同一事务内读回。核心在同一主体重新登录续期会话、以及保留期内已认证请求续期本人过期会话时调用它，以返回记录的 `ClientIDs` 作为本请求的 client 列表。MUST 用例 `RenewSessionUpdatesOnlyTimes`、`RenewSessionKeepsClientAddedAfterRead`、`RenewSessionMissingReturnsSentinel` 检查以上语义，`NoBackgroundGoroutines` 也调用该方法；MAY 用例 `ConcurrentRenewAndAddClientIDNoLoss` 做并发压测。`UpdateSession` 语义不变。
2. **`session.Store.TouchSession`。** `TouchSession(ctx, sessionID, renewed) error` 在存储锁或事务内只把记录的 `Renewed` 置为参数值，其余字段（`SubjectID`、`DisplayName`、`Created`、`Expires`、`ClientIDs` 及按主体的索引）保持存储中的当前值，返回 nil；不判过期，过期记录同样盖；不比较新旧 `Renewed`，按参数写入；记录不存在返回 `ErrSessionNotFound`，不新建记录。同样须是一次原子操作，不得先读出整条记录再整条写回（那样会覆盖并发经 `AddClientID` 追加的 client，并把并发 `RenewSession` 写入的较新 `Expires` 回滚）：如 SQL 的 `UPDATE sessions SET renewed = $2 WHERE id = $1`，按匹配行数为 0 判定不存在。只把实际改变的行计为影响行的介质（如未开启 `CLIENT_FOUND_ROWS` 的 MySQL）上，以相同的 `Renewed` 再次盖时影响行数为 0，须按匹配行数判定不存在（或开启 `CLIENT_FOUND_ROWS`），不得按改变行数判定。核心的 `Coordinator.ValidateSession`（带 `sid` 的 access token 经 userinfo 或内省校验时）在记录未过期时调用它盖 `Renewed`，不分撤销开关。MUST 用例 `TouchSessionUpdatesOnlyRenewed`、`TouchSessionKeepsWritesAfterRead`、`TouchSessionMissingReturnsSentinel` 钉住顺序语义（只改 `Renewed`、调用方读出后的写入不被覆盖、缺失返回 sentinel），`NoBackgroundGoroutines` 也调用该方法；真实并发下的原子性只由 MAY 用例 `ConcurrentTouchRenewAndAddClientIDNoLoss` 压测，MUST 用例是顺序执行的，查不出内部先读后整条写回的实现。
3. **`storage` / `keymgmt`：无用例变化。** `storagetest` 与 `keymgmttest` 只随 lockstep 升至 `6.0.0`，对应实现无须改动。
4. **`ConformsTo()` 改返回 `6.0.0`。** 通过 6.0.0 套件后，每个 `storage` / `session` / `keymgmt` store 类型都改返回 `6.0.0`。
5. **`replaytest` 不变。** 重放登记适配器继续返回 `replaytest.SuiteVersion`（`1.0.0`），宿主对它单独比较。

宿主侧（不涉及适配器）：

- 按相等比较 `ConformsTo()` 的宿主，比较值随 `storagetest.SuiteVersion` 变为 `6.0.0`。wicket-pg 自 `v0.5.0` 起返回 `6.0.0`，可与本版本组合；从 wicket-pg v0.4.x 升级须停机迁移（见「PostgreSQL 适配器」节的版本注意）。
- 自行包装 `session.Store`（例如加指标、日志的装饰器）的宿主须补上 `RenewSession` 与 `TouchSession` 的转发；内嵌 `session.Store` 接口的包装无须改动即可编译。
- 行为变化：开启撤销开关时，会话续期不再覆盖并发加入的 client，登出通知覆盖它们；`Coordinator.ValidateSession`（不分开关）盖 `Renewed` 时不再覆盖并发加入的 client，也不再回滚并发续期写入的较新 `Expires`（见 `CHANGELOG.md` 的 `[0.15.0]`）。
- 存储错误文本：wicket 返回给宿主的错误与 wicket 日志中，存储端口的错误只呈现操作名与存储错误的 Go 类型，不再含其原文（原文可能复述句柄、会话 id 或 user code）；原错误仍可经 `errors.Is` / `errors.As` 取回。按错误文本匹配存储错误的宿主须改用 `errors.Is` / `errors.As`（见 `CHANGELOG.md` 的 `[0.15.0]`，DW-614）。

## 升级到契约套件 5.0.0（v0.13.0）

本版本做端口契约的第四次统一升版：`storagetest`、`sessiontest`、`keymgmttest` 三套 lockstep 由 `4.0.0` 升至 `5.0.0`。判定依据是本批改了既有接口的签名（`DeviceFlowStore.UpdateByUserCode` 与 `BackchannelAuthenticationRequestStore.UpdateBackchannelAuthenticationRequest` 增加 `expectedVersion` 参数，`DeviceFlowStore` 新增 `TakeByDeviceCode`），`storagetest` 与 `sessiontest` 也新增或改写了 MUST 用例，属大版本；`keymgmttest` 没有用例变化，只因 lockstep 同步，宿主仍只比一个数。wicket 本身不检查 `ConformsTo()`；按相等比较 `ConformsTo()` 与 `SuiteVersion` 的宿主，会在自己的装配校验中拒绝仍返回 `4.0.0` 的适配器。

适配器逐项清单：

1. **`DeviceFlowStore`：版本守卫与原子取出。** `models.DeviceCode` 新增 `Version int`，适配器须持久化它；`StoreDeviceAuthorization` 写入版本 1 并回写调用方的 `data.Version`。`UpdateByUserCode(ctx, userCode, data, expectedVersion)` 只在存储的版本等于 `expectedVersion` 时替换记录，新记录版本为 `expectedVersion+1` 并回写调用方的 `data.Version`；版本不符返回 `ErrVersionConflict` 且记录不变，user code 不存在返回 `ErrNotFound` 且不新建记录（见「存储契约要点」的「并发更新需要版本号」）。新增 `TakeByDeviceCode(ctx, deviceCode)`：原子地取出 device code 下的记录并连同其 user code 一并删除，返回该记录；未命中返回 `(nil, ErrNotFound)`，同一 device code 的并发取出恰一个成功、其余均得 `ErrNotFound`，取出后经 `FindByDeviceCode` 与 `FindByUserCode` 均查不到；取出不判过期。须在单条原子操作内完成，不得拆成先读后删两步（做法同「一次性兑换靠原子取出」）。`RemoveByDeviceCode` 不变。MUST 用例 `UpdateVersionGuarded`、`ConcurrentUpdatesExactlyOnce`、`TakeExactlyOnceUnderConcurrency` 检查以上语义，既有的设备流用例改为带读到的版本调用 `UpdateByUserCode`。
2. **`BackchannelAuthenticationRequestStore`：版本守卫。** `models.BackchannelAuthenticationRequest` 新增 `Version int`，适配器须持久化它；`StoreBackchannelAuthenticationRequest` 写入版本 1 并回写调用方的 `data.Version`。`UpdateBackchannelAuthenticationRequest(ctx, requestID, data, expectedVersion)` 与上一项同一形态：版本相等才替换、成功时版本加一并回写，不符返回 `ErrVersionConflict` 且记录不变，request id 不存在返回 `ErrNotFound` 且不新建记录。MUST 用例 `UpdateVersionGuarded`、`ConcurrentUpdatesExactlyOnce` 检查以上语义；`StateMigrationUpdatesReadBack` 改为对读到的记录副本、带读到的版本更新。
3. **`PersistedGrantStore.RemoveAll`：只按主体删除。** 只设 `SubjectId` 的过滤器（`PersistedGrantService.RemoveAllGrantsAsync(ctx, subjectId, "", "")` 当时使用的形态，现在仍用于持久化 grant 的 store）删除该主体的全部授权，不论其 client、会话与类型，不动其他主体的授权；未设的过滤字段不得按空值绑定参与匹配。MUST 用例 `RemoveAllBySubjectOnly` 检查该语义（按 client、按会话的过滤形态见「按 client、按会话、按用户批量删除」）。
4. **`RefreshTokenStore.UpdateRefreshToken`：句柄不存在即失败。** 对不存在或已删除的句柄返回包装 `ErrNotFound` 的错误，且不新建记录，不得实现成 upsert。MUST 用例 `UpdateMissingHandleNotFound` 检查该语义；`AccessTokenAndProofBindingRoundTrip` 另查 refresh token 内嵌的每个 access token 模型的 `IncludeJwtId` 经存储与更新后不变。
5. **client 存储与 client 注册存储：新字段往返。** `models.Client` 新增 `BackchannelAuthenticationRequestSigningAlgorithm`，读回的 client 须保留它（丢失时该 client 的签名 CIBA 请求一律被拒）。client 注册套件的夹具已设该字段，既有 client 往返 MUST 用例（如 `RegisterRoundTrip`）据此检查。按 `storage.EncodeClient` / `DecodeClient` 存取不透明字节的适配器无须改动；自行逐字段映射 client 的实现须补上该字段。
6. **`session.Store`：读路径不判过期。** `GetSession` 照常返回过期记录，`GetSessionsBySubjectID` 照常列出过期记录，读路径不回收；过期判定在核心侧。MUST 用例 `ExpiredRecordStillReadable`、`ExpiredRecordStillListedBySubject` 检查该语义；与之矛盾的 MAY 用例 `LazyExpiryReclaimsOnRead` 已删除。`AddClientID` 不判过期：对过期记录同样（去重）追加 client id，对不存在的记录仍为空操作。过期记录只经 `DeleteExpired` 回收；`v0.14.0` 起，核心的 `Coordinator.ValidateSession` 判定过期后也不删除记录（MUST 用例 `ExpiryJudgementLivesInCoordinator` 检查过期记录在校验后仍可读，这是核心行为断言，适配器无须改动）。`v0.14.0` 起，开启撤销开关的宿主，`DeleteExpired` 的 `cutoff` 应不晚于 `now − ExpiredSessionRetention`（见「驱动清理」）。
7. **`keymgmt`：无用例变化。** `keymgmttest` 只随 lockstep 升至 `5.0.0`，`RecordStore` 实现无须改动。
8. **`ConformsTo()` 改返回 `5.0.0`。** 通过 5.0.0 套件后，每个 `storage` / `session` / `keymgmt` store 类型都改返回 `5.0.0`。
9. **`replaytest` 不变。** 重放登记适配器继续返回 `replaytest.SuiteVersion`（`1.0.0`），宿主对它单独比较。

宿主侧（不涉及适配器）：

- 按相等比较 `ConformsTo()` 的宿主，比较值随 `storagetest.SuiteVersion` 变为 `5.0.0`。wicket-pg 没有面向 `5.0.0` 的版本：使用 wicket-pg 的宿主跳过 v0.13.0、v0.14.0，直接升到 wicket v0.15.0 + wicket-pg v0.5.0（见「升级到契约套件 6.0.0（v0.15.0）」）。
- 直接调用 `services.DeviceFlowCodeService` 的宿主随端口改签名：`UpdateByUserCode` 增加 `expectedVersion int`，新增 `TakeByDeviceCode`。
- 自行包装 `DeviceFlowStore` 或 `BackchannelAuthenticationRequestStore` 的宿主（例如加指标、日志或审批逻辑的装饰器）须随端口改签名：`UpdateByUserCode` 与 `UpdateBackchannelAuthenticationRequest` 原样透传 `expectedVersion`，不吞掉内层回写的 `data.Version`，也不把 `ErrVersionConflict` 改包成其他错误；`DeviceFlowStore` 的装饰器还须补上 `TakeByDeviceCode` 的转发。内嵌端口接口的包装无须改动即可编译，但其覆写的方法同样要改签名。
- 自行写入 CIBA 批准或拒绝的宿主须处理版本守卫：读出请求，在副本上改 `Status`，带读到的 `Version` 调用 `UpdateBackchannelAuthenticationRequest`；轮询也会推进版本，遇到 `ErrVersionConflict` 时重读请求，仍为 pending 才再写一次，否则视为已处理；得到 `ErrNotFound` 时视为请求已不存在。之后的版本提供决定服务，由库完成这些步骤，建议改用，见 [API 契约 · CIBA 决定与 ping 通知](./api-contracts.md#ciba-决定与-ping-通知)。
- 其余公开 API 变化只列名称，细节与迁移方法见 `CHANGELOG.md` 的 `[0.13.0]`：`auth/core.SecureDataFormat[T]` 的 `Protect` / `ProtectWithPurpose` 返回 error；`services.BackchannelAuthenticationNotificationService.Notify(ctx, request)`；`services/impl.NewInteractionService` 去掉两个未用参数；声明 `RequireAsymmetricRequestObjects()` 或开启高安全档位时，签名 CIBA 请求须 client 登记 `BackchannelAuthenticationRequestSigningAlgorithm`；默认 `validators/impl.ClientConfigurationValidator` 拒绝该字段配置不当的 client；会话过期后同一主体重新登录沿用会话的语义（见 [API 契约 · 会话主体变化时撤销原会话授权](./api-contracts.md#会话主体变化时撤销原会话授权)）。

## 升级到契约套件 4.0.0（v0.10.0）

本版本做端口契约的第三次统一升版：`storagetest`、`sessiontest`、`keymgmttest` 三套 lockstep 由 `3.0.0` 升至 `4.0.0`。判定依据是本批改了既有接口（`RefreshTokenStore` 新增方法），属大版本；`sessiontest` 与 `keymgmttest` 没有用例变化，只因 lockstep 同步，宿主仍只比一个数。wicket 本身不检查 `ConformsTo()`；按相等比较 `ConformsTo()` 与 `SuiteVersion` 的宿主，会在自己的装配校验中拒绝仍返回 `3.0.0` 的适配器。

适配器逐项清单：

1. **`RefreshTokenStore.RemoveOnlineRefreshTokensBySession`。** 删除 `SessionId` 等于参数、且 `AuthorizedScopes` 不含精确元素 `offline_access` 的全部 refresh token，返回删除条数；零匹配与空参数返回 `(0, nil)`，空参数不得删 `SessionId` 为空的记录；含 `offline_access` 的、其他会话的、无会话标识的记录不动；`offline_access_extended` 这类 scope 不算离线，须按元素精确比较；不支持事务的介质可以部分完成但须返回错误（见「按 client、按会话、按用户批量删除」）。MUST 用例 `RemoveOnlineBySessionIsolated` 检查以上语义，忽略 scope（删整个会话）或按子串匹配 `offline_access` 的实现都会被拒；`ScopedRemoveEmptyArgumentMatchesNothing` 与 `NoBackgroundGoroutinesScopedRemoval` 也调用该方法。`AuthorizedScopes` 为 nil 或空的记录不含 `offline_access`，算在线、须删除。scope 存为数组列（如 PostgreSQL `text[]`，以 `scopes IS NULL OR NOT ('offline_access' = ANY(scopes))` 判定——单写 `NOT ('offline_access' = ANY(scopes))` 对 NULL 列得 NULL，会漏删）或序列化载荷时都须保证元素级比较。
2. **`ConformsTo()` 改返回 `4.0.0`。** 通过 4.0.0 套件后，每个 `storage` / `session` / `keymgmt` store 类型都改返回 `4.0.0`。
3. **`replaytest` 不变。** 重放登记适配器继续返回 `replaytest.SuiteVersion`（`1.0.0`），宿主对它单独比较。

宿主侧（不涉及适配器）：

- 按相等比较 `ConformsTo()` 的宿主，比较值随 `storagetest.SuiteVersion` 变为 `4.0.0`；在适配器仓发布对应版本前，须暂留在与其凭证相符的 wicket 版本。wicket-pg 自 `v0.4.0` 起返回 `4.0.0`、实现了新方法，可与 wicket v0.10.0 至 v0.12.0 组合。
- 新开关 `ServerConfig.SetRevokeOnlineRefreshTokensOnLogout` 与高安全档位会在 end-session 回调时调用新方法（见 [API 契约 · 登出时撤销在线 refresh token](./api-contracts.md#登出时撤销在线-refresh-token)）；未声明开关、未开档位时核心不调用它。

## 升级到契约套件 3.0.0（v0.8.0）

v0.8.0 做端口契约的第二次统一升版：`storagetest`、`sessiontest`、`keymgmttest` 三套 lockstep 由 `2.0.0` 升至 `3.0.0`。判定依据是本批改了既有接口（`DeviceFlowStore` 新增方法），并把既有 MAY 用例升为 MUST、新增收紧既有方法契约的 MUST 用例，属大版本；`sessiontest` 与 `keymgmttest` 没有用例变化，只因 lockstep 同步，宿主仍只比一个数。收紧的都是丢失后会让安全语义静默失效（fail-open）的字段与语义：丢字段或不做原子版本比较的适配器在 2.0.0 套件下能通过，在 3.0.0 套件下被拒。wicket 本身不检查 `ConformsTo()`；按相等比较 `ConformsTo()` 与 `SuiteVersion` 的宿主，会在自己的装配校验中拒绝仍返回 `2.0.0` 的适配器。

适配器逐项清单：

1. **`DeviceFlowStore.RemoveDeviceCodesBySession`。** 删除 `SessionId` 等于参数的全部设备流记录并返回删除的授权记录条数（一条记录含设备码与用户码，计 1）；零匹配与空参数返回 `(0, nil)`；被删记录经 `FindByDeviceCode` 与 `FindByUserCode` 均返回 `ErrNotFound`；不支持事务的介质可以部分完成但须返回错误（见「按 client、按会话、按用户批量删除」）。会话标识通常在批准时经 `UpdateByUserCode` 写入，而不是在 `StoreDeviceAuthorization` 时：适配器须在更新时同步可索引的会话列，只在插入时建立会话索引的实现会被 `MUST/RemoveBySessionIsolated` 拒绝。
2. **字段往返。** `RefreshToken.ConsumedTime` 与 `RotatedTo`（`MUST/ConsumedMarkRoundTrips`）；`RefreshToken.AccessTokens` 每一项（含资源键项）的 `ClientId` 与 `AccessTokenType`，以及 `RefreshToken.DPoPKeyThumbprint`，经存储与更新两条路径（`MUST/AccessTokenAndProofBindingRoundTrip`）；`AuthorizationCode.DPoPKeyThumbprint`，经读取与原子取出（`MUST/ProofBindingRoundTrips`）；`Client.InitiateLoginUri` 与 `Client.RequireDPoP`（client 注册套件逐字段比对 client 的 MUST 用例）。按 `storage.EncodeClient` / `DecodeClient` 存不透明字节的 client 适配器无须改动。
3. **`PersistedGrantStore.RemoveAll` 单条件过滤。** 只设 `ClientId` 的过滤器（删除 client 的级联撤销用的形态）删除该 client 的全部授权，不论 subject（`MUST/RemoveAllByClientOnly`）；只设 `SessionId` 的过滤器（会话主体变化撤销用的形态）删除该会话的全部授权，不论 subject 与 client，`SessionId` 为空的授权不动（`MUST/RemoveAllBySessionOnly`）。两者都只删匹配的授权。用 `PersistedGrantFilter.Validate()` 守卫查询的适配器依赖 v0.8.0 对它的订正：此前只设 `ClientId`、`ClientIds`、`Type` 或 `Types` 之一的过滤器会被判为未设过滤值，现在只有六个条件都为空（空串、零长切片）才报错。
4. **`UpdateRefreshToken` 原子版本比较。** 同一 `expectedVersion` 的并发更新恰一个成功、其余得 `ErrVersionConflict`（`MUST/ConcurrentUpdateSucceedsOnce`）。先读版本再写的实现可能被该用例拒绝，但用例只能检出它能复现的竞争，实际适配器的竞争窗口未必被命中，原子性仍由适配器自己负责：比较与写入须是一次原子操作，如带版本条件的 `UPDATE ... WHERE version = $n` 并以影响行数判定。
5. **`ConformsTo()` 改返回 `3.0.0`。** 通过 3.0.0 套件后，每个 `storage` / `session` / `keymgmt` store 类型都改返回 `3.0.0`。
6. **`replaytest` 不变。** 重放登记适配器继续返回 `replaytest.SuiteVersion`（`1.0.0`），宿主对它单独比较。

宿主侧（不涉及适配器）：

- 按相等比较 `ConformsTo()` 的宿主，比较值随 `storagetest.SuiteVersion` 变为 `3.0.0`；在适配器仓发布对应版本前，须暂留在与其凭证相符的 wicket 版本。
- 会话主体变化时撤销原会话授权现在也删除该会话内批准、尚未兑换的设备码（见 [API 契约 · 会话主体变化时撤销原会话授权](./api-contracts.md#会话主体变化时撤销原会话授权)）。直接调用 `services/impl.NewSessionGrantRevoker` 的宿主须在 `codes` 之后传入 `storage.DeviceFlowStore`（破坏性签名变更）；经组合根装配的宿主无须改动。

## 升级到契约套件 2.0.0（v0.5.0）

v0.5.0 把一批端口变更合在一个大版本里发出：`storagetest`、`sessiontest`、`keymgmttest` 三套 lockstep 由 `1.1.0` 升至 `2.0.0`。判定依据是本批改了既有接口（四个 store 端口新增方法；`validators.AuthorizeRequestValidator.Validate` 加参数），并新增了收紧既有方法契约的 MUST 用例（单句柄删除对缺失返回 nil），属大版本；`sessiontest` 与 `keymgmttest` 没有用例变化，只因 lockstep 同步，宿主仍只比一个数。wicket 本身不检查 `ConformsTo()`；按相等比较 `ConformsTo()` 与 `SuiteVersion` 的宿主，会在自己的装配校验中拒绝仍返回 `1.1.0` 的适配器。

适配器逐项清单：

1. **既有端口的新增方法。** `AuthorizationCodeStore.TakeAuthorizationCode`（原子取出，见「存储契约要点」）；`RemoveAuthorizationCodesByClient` / `BySession`、`RemoveRefreshTokensByClient` / `BySession`、`RemoveReferenceTokensByClient` / `BySession`、`RemoveUserConsentsByClient`（见「按 client、按会话、按用户批量删除」）。
2. **新端口（按需实现）。** 提供 PAR 时实现 `storage.PushedAuthorizationRequestStore`（见「注入 PAR 存储与 PAR 数据保护」）；提供 client 注册时实现 `storage.ClientRegistrationStore` 并同时实现 `storage.ClientOriginLookup`（见「注入可写 client 注册存储」）；提供 client 读取时，注入 `SetClientStore` 的值须实现 `storage.ClientOriginLookup`，且 client 不存在时返回 `storage.ErrNotFound`（不得返回 `(nil, nil)`），基础设施故障原样返回、不包成 `ErrNotFound`（见「注入可写 client 注册存储」节末的 `FindClientById` 错误语义表）。各端口分别跑 `RunPushedAuthorizationRequestStoreSuite` / `RunClientRegistrationStoreSuite`。
3. **单句柄删除对缺失返回 nil。** 全部单句柄删除与 `RemoveReferenceTokens` 零匹配都返回 nil（见「删除不存在的句柄返回 nil」）；之前把缺失报成错误的适配器须改。
4. **可见、可索引字段。** 授权码、refresh token、reference token 的 `client_id` 与会话标识，用户同意的 `client_id`；PAR 记录的 `ClientId` 与三个时间字段；注册记录的 client id、修订号、注册访问令牌摘要与注册时间。载荷（PAR 参数、`*models.Client`）一律只存不透明字节。
5. **键函数。** PAR 记录的键只经 `storage.PushedAuthorizationRequestKey` 求得，适配器不生成、不解析句柄。
6. **`ConformsTo()` 改返回 `2.0.0`。** 通过 2.0.0 套件后，每个 `storage` / `session` / `keymgmt` store 类型都改返回 `2.0.0`。
7. **`replaytest` 不变。** 重放登记适配器继续返回 `replaytest.SuiteVersion`（`1.0.0`），宿主对它单独比较。

宿主侧（不涉及适配器）：client store 缝与 authorization parameters message store 缝为可选缝；PAR 与 client 注册的缝为特性条件必需缝，`AllowInMemoryFallback()` 不豁免；PAR 数据保护缝拒绝默认实现且无回退；`ValidatingClientStore` 对缺失返回 `storage.ErrNotFound`、校验失败返回包 `storage.ErrInvalidClientConfiguration` 的错误；凭证兑换与内省路径据此做存在性闸门。RFC 7592 的读取（读时轮换 secret）与更新都经可写 client 端口的「带期望 `Revision` 的更新」写回，删除经 `RemoveClientRegistration` 同样带期望 `Revision`，冲突时都重新加载重试，见 [API 契约](./api-contracts.md)「客户端配置的读取、更新与删除（RFC 7592）」。

## AD-21 约束：为多 issuer 留余地

FR33 的单 issuer 裁决维持不变；本批新端口按以下约束设计，使日后引入 issuer 分区时无须为它们做数据迁移：

- **无全量枚举。** `PushedAuthorizationRequestStore` 与 `ClientRegistrationStore` 都不提供无过滤条件的枚举方法；`ClientOriginLookup` 带 origin 过滤条件，不在此列。适配器不得为方便自行加枚举出口。
- **PAR 句柄全局唯一随机。** `request_uri` 由核心经 `storage.NewPushedAuthorizationRequestURI()` 以 `crypto/rand` 32 字节生成，不用序号或任何可能在不同 issuer 间重复的自然键；store 只见其摘要键。
- **`client_id` 全局唯一随机。** 动态客户端注册（`clientregistration`）签发的 `client_id` 为 `crypto/rand` 的 32 字节随机值（base64url），不用序号或自然键；`RegisterClient` 接受调用方给出的 id，碰撞（含墓碑）返回 `ErrDuplicateHandle`，注册端点据此换新 id 重试。
- **不带 issuer 字段。** `models.PushedAuthorizationRequest` 与 `models.ClientRegistration` 都不携带 issuer 或租户字段，端口方法也不接收这类参数；适配器的 schema 不应预先加入此列。

## 编写适配器

若要为新介质编写适配器，最低要求：

1. **独立仓** `require github.com/gonewx/wicket`，实现所需 store 端口。
2. **通过契约套件** —— 引入 `storage/storagetest`，跑全部 MUST 级用例，容器/夹具自备。
3. **暴露 `ConformsTo()`** 返回所依据的 `storagetest.SuiteVersion`。
4. **自备迁移** —— 表所有权归你的仓。
5. **血缘门禁** —— 移植 wicket 的等效门禁（文件头归属断言、禁上游血缘标注、commit message 扫描）。跨仓不等于免除血缘纪律（AD-14）。
6. **LICENSE / NOTICE / PROVENANCE** —— 新仓属独立实现模块，须自备三件套并留独立设计记录。

**schema 独立设计**（AD-10）：表结构须从 wicket 端口的读写访问模式推导——按句柄取用、按 subject 批量吊销、按过期时间清理——而不是逐一映射 `storage/models/*.go` 的字段（那些 model 带上游 Apache 血缘）。留存设计记录说明每张表、每个索引对应哪条端口方法。序列化载荷沿用 `PersistentGrantDataContainer` 的版本容器形态以单列存储。列名的 snake_case 转写属语言惯例，但禁止照搬上游 EntityFramework 的表名、实体划分与列集合。

**日志与凭据**（AD-12）：日志经注入的 `*slog.Logger`，不自建 logger 或写 stdout。**禁止**把令牌值、句柄、密钥、client secret 写入任何级别的日志——只记其存在性与标识符前缀。

## 当前状态与前置条件

本文所述形态的落地依赖一条不可颠倒的顺序链；wicket 首版 `v0.1.0` 已发布，链上其余前置环节均已解除；适配器仓 `github.com/gonewx/wicket-pg` 已发布 `v0.7.0`（面向 wicket v0.30.0，契约套件 `7.1.0`）并完成 `require wicket` 接入（见上文「PostgreSQL 适配器」节）。

```
godi 建远端托管 → godi 发版 → 进 wicket go.mod → 清 go.work 遗留
  → AD-3 契约修正 + AD-4 注入缝统一 + AD-11 句柄职责收敛
  → storagetest 契约套件 → 血缘证据链核验 → Go 1.27 正式版
  → wicket v0.x 首个 tag → 适配器仓 require wicket
```

已解除的前置：

- `github.com/gonewx/godi` 已发布 `v0.1.0` 并入 `go.mod`；wicket 首个版本 `v0.1.0` 发布后即可被外部 `go get`（需 Go 1.27 工具链）。
- `go.mod` 已切 `go 1.27` 无 rc directive；首个 tag 不携带 rc。
- Go 1.27 正式版已发布，`mise.toml` 工具链 pin 已由 release candidate 切至正式版 `1.27.0`。

**PostgreSQL 适配器已实现并发布。** `github.com/gonewx/wicket-pg`（module `github.com/gonewx/wicket-pg`）为 PostgreSQL 适配器仓，十一个 store 实现、schema 与迁移（`000001` 至 `000008`）均已落地，表所有权归该仓。当前版本 `v0.7.0` 面向 wicket v0.30.0，`ConformsTo()` 返回契约套件 `7.1.0`；停留在较早 wicket 版本的宿主按「PostgreSQL 适配器」节的版本注意选用对应的适配器版本（wicket v0.27.0 至 v0.29.0 用 `v0.6.0`，wicket v0.15.0 至 v0.17.0 用 `v0.5.0`，wicket v0.10.0 至 v0.12.0 用 `v0.4.0`，wicket v0.8.0 用 `v0.3.0`，wicket v0.1.x 用 `v0.1.3`）。从 wicket-pg v0.5.0 或 v0.4.x 升级都须停机迁移，见同一处说明与「[升级到契约套件 6.0.0（v0.15.0）](#升级到契约套件-600v0150)」。快速开始见上文「PostgreSQL 适配器」节与适配器仓 README。

## 重放登记适配器

重放登记是独立于上文三族的第四个端口：它让一次性标识（客户端断言的 `jti`、DPoP proof 的 `jti`、CIBA 签名 request object 的 `jti`）在有效期内只被接受一次，多副本部署下也成立。端口定义在 `replay` 包，契约套件在 `replay/replaytest`。

```go
type Registry interface {
    Register(ctx context.Context, key string, expiresAt time.Time) error
    RemoveExpired(ctx context.Context, cutoff time.Time) (int, error)
}
```

- `Register` 是 insert-only 的原子登记：键未登记时返回 nil；已登记且尚未回收时返回 `replay.ErrDuplicateHandle`，已存记录（含过期时刻）原样不变。同一键的并发登记恰有一个成功。空键或零值过期时刻返回 `replay.ErrInvalidArgument`。
- `RemoveExpired` 回收过期时刻**严格早于** `cutoff` 的记录并返回本次回收数；过期时刻等于 `cutoff` 的记录保留。
- 端口没有读取、按键删除、枚举操作，也**不看任何时钟**：已登记而未回收的键，不论其过期时刻是否已过，一律判重复。
- 键由 `replay.Key` 生成（64 个小写十六进制字符的摘要），适配器按字节精确比较，存储中不出现原始 `jti`。`replay.ErrDuplicateHandle` 是 `replay` 包自有的值，与 `storage.ErrDuplicateHandle` 不是同一个；适配器只需 import `replay`。

**当前状态：** 这条注入缝只在依赖它的特性启用时才是必需的。自 v0.4.0 起，`private_key_jwt` 客户端认证（`ServerConfig.EnablePrivateKeyJwt`）依赖它；DPoP（`ServerConfig.EnableDPoP`）同样依赖它。任一启用后未注入即 `Freeze()` 失败。CIBA request object 的 `jti` 重放拒绝（特性名 `ciba_request_object`）只在 request object 要求非对称签名（`RequireAsymmetricRequestObjects()` 或高安全档位）时存在：高安全档位下它总是依赖这条缝，未注入也未声明内存回退即 `Freeze()` 失败；仅单项声明 `RequireAsymmetricRequestObjects()` 时，已注入或声明了内存回退才启用该检查，两者皆无则不做重放检查、也不因此失败。未启用任何依赖特性时它不参与 `Freeze()` 校验，wicket 也不会读取它，现有装配无须改动。

### 注入与回退

```go
cfg.SetReplayRegistry(registry) // 或 cfg.SetReplayRegistryProvider(func() replay.Registry { ... })
```

依赖它的特性启用后，未注入重放登记的装配在 `Freeze()` 失败。**全局的 `AllowInMemoryFallback()` 不豁免这条缝**；要用内存实现，须针对它单独声明：

```go
// 仅单进程部署或开发环境
cfg.AllowInMemoryReplayRegistryFallback()
```

内存实现 `replay.MemoryRegistry` 只在单个进程内正确：各副本各有一份记录，在一个副本上用过的标识到另一个副本还能再用一次。落到内存实现时 wicket 记一条 WARN。

### 单独比较 `SuiteVersion`

`replaytest.SuiteVersion` 自 `1.0.0` 起**单独计版本**，不随 `storagetest` / `sessiontest` / `keymgmttest` 三套一起步进，它们的版本也不因它而变。重放登记适配器是独立的 store 类型（不与其他端口的 store 合为一个类型），暴露 `ConformsTo()` 返回它验证所依据的 `replaytest.SuiteVersion`。宿主对它单独做相等比较，不与 `storagetest.SuiteVersion` 比：

```go
if got := registry.ConformsTo(); got != replaytest.SuiteVersion {
    log.Fatalf("重放登记适配器契约版本不匹配: 适配器=%s, wicket 要求=%s", got, replaytest.SuiteVersion)
}
```

适配器在自己的测试里备好介质后调用 `replaytest.RunRegistrySuite(t, newRegistry)`，`newRegistry` 每次返回一个全新且空的登记。MUST 级用例恒运行；`replaytest.WithMay(true)` 另加 MAY 级用例。套件不看钟也不等待，时刻全部取自固定常量：基准为 `2100-01-01T00:00:00Z`、前后各不超过十小时，另有一个只用于「已过期但未回收」用例的 `2001-01-01T00:00:00Z`；所以介质须能存储并比较这两处的时刻。

通过套件**不等于**满足全部契约，有两条硬性要求套件钉不住：

- **原子性。** 并发用例对"先查后写"的检出力取决于查与写之间的窗口：窗口是一次网络或磁盘往返时能稳定暴露，窗口只有纳秒级时几乎检不出。适配器不得以该用例通过作为原子性的证明，须由介质的原子原语（唯一约束上的插入、条件写入等）保证。
- **原生 TTL。** 套件无法检出介质原生 TTL，通过套件不构成未使用 TTL 的证明（见下节）。

### 介质不得淘汰未过期记录

这是**宿主的部署责任**。记录只能经 `RemoveExpired` 回收，由宿主按自身调度驱动；适配器不得使用介质原生 TTL 或淘汰策略，也不得在 `Register` 里顺手回收或自起后台任务（AD-12）。

理由在于失败的方向：未回收的键一律判重复，所以回收得晚只是多占空间，不影响正确性；而介质若在记录到期前把它丢掉（内存上限触发的淘汰、原生过期、未持久化时的重启），被丢掉的标识就会被再次接受，重放防护在无任何报错的情况下失效。因此介质须配置为**不淘汰**，适配器文档须写明它所要求的介质配置，宿主部署时须照此核对。

介质的时间精度粗于纳秒时，存储过期时刻只许向后取整（变晚），不许向前截断。

## 相关文档

- ARCHITECTURE-SPINE — 权威架构约束（开发工作区 `_bmad-output/` 下，不随发布产物分发）
- [架构文档](./architecture.md) — 整体架构
- [外部认证提供者配置指南](./external-providers-guide.md) — 无状态验签路径（不需要 store）
- [开发指南](./development-guide.md) — 构建与测试
- [PROVENANCE.md](../PROVENANCE.md) — 血缘声明与桶归属
