# Wicket 项目文档索引

## 项目概览

- **类型：** 单体 Go 库
- **主语言：** Go 1.27（mise pin `1.27`，跟随最新补丁版）
- **架构：** 服务/API 驱动 + 依赖注入组合根
- **用途：** OpenID Connect / OAuth 2.0 身份认证服务器中间件

## 快速参考

- **Module：** `github.com/gonewx/wicket`（已发布至 v0.12.0，明细见 [CHANGELOG](../CHANGELOG.md)）
- **DI 框架：** godi v0.2.0（以 `go.mod` 为准；生成器经 `go tool godi-gen` 调用，生成指令自带 `GOWORK=off`）
- **入口点：** `server.UseWicket()` → 中间件链
- **组合根：** `di/root.go` → `di/container_gen.go`
- **配置缝：** `di/server_config.go`（ServerConfig）

## 生成的文档

- [项目概览](./project-overview.md)
- [架构文档](./architecture.md)
- [源码树分析](./source-tree-analysis.md)
- [开发指南](./development-guide.md)
- [API 端点](./api-contracts.md)
- [外部认证提供者配置指南](./external-providers-guide.md)
- [存储持久化接入指南](./storage-persistence-guide.md) — 宿主如何装配持久化 store（含 PostgreSQL 适配器）
- [FAPI 2.0 Security Profile conformance 自测记录](./conformance/fapi2-security-profile.md) — 以 OpenID Foundation conformance suite 5.3.4 对高安全档位测试宿主的一轮自测结果

## 现有文档

- [PROVENANCE.md](../PROVENANCE.md) — Apache 2.0 血缘声明
- [NOTICE](../NOTICE) — 归因通知
- [LICENSE](../LICENSE) — Apache 2.0 许可证
- [project-context.md](../_bmad-output/project-context.md) — AI Agent 上下文规则

## 快速开始

```bash
# 1. 安装工具链
mise install

# 2. 构建
GOWORK=off mise exec -- go build ./...

# 3. 运行测试（./... 包含 tests/e2e，需要证据仓，见下）
GOWORK=off mise exec -- go test ./...

# 4. 代码生成（修改 di/ 后）
GOWORK=off mise exec -- go generate ./...
```

第 3 步的 `./...` 包含 `tests/e2e`，其溯源类测试需要私有证据仓，在兄弟位置找不到即失败。证据仓不在兄弟位置时，设 `WICKET_EVIDENCE_ROOT` 为其绝对路径；没有证据仓时，排除该包运行（详见[开发指南的「构建命令」](./development-guide.md#构建命令)）：

```bash
pkgs="$(GOWORK=off mise exec -- go list ./... | grep -vE '/tests/e2e(/|$)')" && GOWORK=off mise exec -- go test $pkgs
```

## 宿主集成示例

```go
root, err := di.NewRoot()
if err != nil {
    return err
}
defer root.Close()

// 通过 ServerConfig 注入存储、客户端、密钥等
cfg := godi.GetRequired[*di.ServerConfig](root)
cfg.SetClients(...)
cfg.SetSigningCredentialStores(...)

cfg.AllowInMemoryFallback() // 仅开发环境：生产应注入全部必需 store 并去掉此调用
cfg.Freeze()                // 执行启动期校验（store 注入、数据保护、高安全档位等），不满足即 panic；之后 ServerConfig 除 SetLogger 外的 setter 均 panic，SetLogger 也须在此前调用才能收到 Freeze 的告警

srv, err := server.DefaultServer(root)
if err != nil {
    return err
}
mux := http.NewServeMux()
mux.Handle("/", srv.UseWicket()(yourAppHandler))
http.ListenAndServe(":8080", mux)
```

---

*生成时间：2026-08-08 | 更新：2026-08-08 全面同步至当时的 v0.1.2；2026-11-25 仅同步版本状态至 v0.12.0（其余内容未全面刷新） | 工作流版本：1.2.0*
