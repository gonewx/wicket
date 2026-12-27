# Wicket 开发指南

## 前置条件

| 工具 | 版本 | 说明 |
|------|------|------|
| Go | 1.27（跟随最新补丁版） | 通过 mise 管理 |
| mise | 最新 | 工具版本管理器 |
| Node | 24.14.0 | 通过 mise 管理，只有测试需要：执行检查会话页的脚本。`mise exec` 会自动安装缺少的工具；PATH 上没有 Node 时这些测试跳过 |
| godi-gen | 与 godi 同步（`go.mod` 的 `tool` 指令锁定） | DI 代码生成器，经 `go tool godi-gen` 调用 |

## 环境设置

```bash
# 安装 mise（如未安装）
curl https://mise.run | sh

# 安装项目锁定的 Go 与 Node 版本
mise install

# 验证
mise exec -- go version
```

离线且没有安装固定版本的 Node 时，`mise exec -- go …` 会因无法安装 Node 而整条失败；此时把命令开头改为 `mise exec go -- go …`，只启用 Go，版本仍取自 `mise.toml`。PATH 上没有 Node 时，检查会话页的脚本测试跳过。

## 构建命令

所有 Go 命令必须通过 mise 调用，确保使用正确版本。主检出可能存在 `go.work`，位于主检出目录内的 worktree 也会向上找到它（该工作区不含 worktree 的模块，`./...` 会直接报错），因此本地的 go generate/build/test/vet 等会解析依赖的命令一律加 `GOWORK=off`，原因见「[打 tag 前核对清单](#打-tag-前核对清单)」：

```bash
# 代码生成（修改 di/ 装配后必须执行）
# 外层 GOWORK=off 作用于 go generate 加载包；di/root.go 的生成指令另自带 GOWORK=off，
# 只作用于生成器本身：在 go.work 下生成器会把版本戳写成 (devel)，与 go.mod 漂移
GOWORK=off mise exec -- go generate ./...

# 构建
GOWORK=off mise exec -- go build ./...

# 运行全部测试（./... 包含 tests/e2e，需要证据仓，见下）
GOWORK=off mise exec -- go test ./...

# 运行集成测试（同样包含 tests/e2e）
GOWORK=off mise exec -- go test -tags=integration ./...
```

**证据仓前提：** 上述两条测试命令的 `./...`（含 `-tags=integration`）都包含 `tests/e2e`，其中的溯源类测试需要私有证据仓，在兄弟位置找不到即失败（见「[持续集成](#持续集成)」的证据仓段落）。证据仓不在兄弟位置或没有证据仓时，二选一：

- 有证据仓但不在兄弟位置：设 `WICKET_EVIDENCE_ROOT` 为证据仓检出的绝对路径后运行原命令。
- 没有证据仓：按 CI 写法排除整个 `tests/e2e` 包：

```bash
# 全部测试，排除 tests/e2e
pkgs="$(GOWORK=off mise exec -- go list ./... | grep -vE '/tests/e2e(/|$)')" && GOWORK=off mise exec -- go test $pkgs

# 集成测试，排除 tests/e2e
pkgs="$(GOWORK=off mise exec -- go list -tags=integration ./... | grep -vE '/tests/e2e(/|$)')" && GOWORK=off mise exec -- go test -tags=integration $pkgs
```

## 提交前门禁

每次提交前必须运行以下三命令，全部通过方可提交：

```bash
GOWORK=off mise exec -- go generate ./...
GOWORK=off mise exec -- go build ./...
GOWORK=off mise exec -- go test ./...
```

第三条命令包含 `tests/e2e`，需要证据仓：不在兄弟位置时设 `WICKET_EVIDENCE_ROOT`（绝对路径）；没有证据仓时改用以下命令（见「[构建命令](#构建命令)」的证据仓前提）：

```bash
pkgs="$(GOWORK=off mise exec -- go list ./... | grep -vE '/tests/e2e(/|$)')" && GOWORK=off mise exec -- go test $pkgs
```

该排除命令弱于完整门禁：它跳过 CI 按名执行的 `tests/e2e` 测试与对该包的 vet，须按「[持续集成](#持续集成)」表另行执行。

**漂移门禁：** `go generate` 后 `git status --porcelain` 必须为空。如果 `di/container_gen.go` 出现未提交修改，说明装配漂移，构建视为失败。

**缓存纪律（工具链版本变更后必读）：** `go test` 会复用构建缓存，输出 `(cached)` 的包并未重新编译。若缓存中残留的是旧工具链编译的产物，「全绿」只反映旧工具链下的结论，不能证明新工具链可用。因此**抬升或切换 Go 版本后的首轮验证，必须以 `go clean -cache` 起步，或全程加 `-count=1`**；发布窗口的绿跑记录应注明是否清过缓存。

判断缓存是否被污染的信号：编译时逐包报 `compile: version "goX" does not match go tool version "goY"`。

## 持续集成

GitHub Actions（`.github/workflows/ci.yml`）在推送分支与 pull request 时运行 `gates`、`race` 两个并行 job，推送 tag 不触发。仓库没有设必需检查，GitHub 不会拦下变红的提交，因此约定：CI 变红即须先修好，再做别的改动；没有全绿的提交不得打 tag。CI 为干净检出，覆盖范围如下（`tests/e2e` 整包只在本地执行）：

| 阶段 | 内容 |
|------|------|
| 工具链 | mise 安装 `mise.toml` pin 的版本（当前 `go = "1.27"`，解析为已安装的最新 1.27.x 补丁版；`node = "24.14.0"` 只供测试使用），不使用运行器自带 Go |
| 依赖整洁 | `go mod tidy -diff` 无输出（只打印差异，不改文件）；失败时本地执行 `go mod tidy` 后提交 |
| 漂移门禁 | `go generate ./...` 后 `git status --porcelain` 必须为空 |
| 构建 | `go build ./...` |
| 全量测试 | `go test -shuffle=on $pkgs`，`$pkgs` 为 `go list ./...` 排除 `tests/e2e` 整包后的包列表（为空即失败），见下；不带 `-tags=integration`，带该标签的测试不在 CI 运行。测试顺序随机，失败时用日志里的种子 `-shuffle=<种子>` 重现，修掉测试间的依赖，不去掉该参数 |
| 竞态测试 | `go test -race -shuffle=on $pkgs`，范围同全量测试；单独的 `race` job，时限 20 分钟。偶发失败须找出原因，不靠重跑了事 |
| 检查会话页脚本 | 按名执行 `./test/integration/handlers/checksession/` 的 `TestCheckSessionScript` 与 `TestCheckSessionFlow`（名单见 `ci.yml` 的 `CHECK_SESSION_SCRIPT_TESTS`），用 Node 执行服务端实际下发的页面脚本。先确认 PATH 上的 Node 就是 `mise.toml` 固定的版本，再调用 `run-named-tests.sh`，任何层级的跳过即失败。全量测试中的同名测试缺 Node 时只会跳过，不作为依据 |
| 协议回归 | `tests/protocol`（协议/契约回归：CIBA、resource indicator、OIDC 外部令牌校验、存储/会话/密钥一致性套件、写语义、运维契约、日志契约、工具链守卫等）——不读证据仓，随全量测试在 CI 执行 |
| 按名门禁 | `tests/e2e` 中 29 个无证据仓依赖的测试，分三步以 `-v -count=1 -run '^...$'` 精确执行：slog 容器门禁 `TestSlogContainerAttributeGateE2E`、`TestSlogContainerAttributeGateDiscriminatesE2E`；From 注释门禁自证 `TestApacheFromCommentGateDetectsViolationsE2E`（只在临时目录夹具上验证检测器，不扫描本仓）；其余 26 个（名单见 `ci.yml` 的 `E2E_REMAINING_TESTS`，其中仅 `TestCommitMessagesUseNeutralTerminologyE2E` 读取本仓完整 git 历史，依赖检出的 `fetch-depth: 0`）。三步都调用 `.github/scripts/run-named-tests.sh <package> <TestName>...`：执行前先逐名断言测试存在，执行后再逐名断言输出含该测试的顶层 `--- PASS:` 行，并断言输出没有任何层级的 `--- SKIP:` 行：名单为空、名字不存在、`go test` 失败，或名单内任一测试未执行、它或其任一子测试被跳过（`t.Skip`），均使该步失败；测试执行过后，一并列出缺 PASS 的测试名与被跳过的测试全名 |
| 按名归类检查 | 三步之前调用 `.github/scripts/check-test-lists.sh <package> <LIST_VARIABLE>...`（名单以环境变量名传入），断言 `go test -list . ./tests/e2e/` 列出的每个顶层测试（Test/Fuzz/Example）恰属执行名单（`ci.yml` 中 `gates` job 的 `E2E_SLOG_TESTS`、`E2E_FROM_COMMENT_TESTS`、`E2E_REMAINING_TESTS`，即三步实际引用的变量）或排除名单 `E2E_EXCLUDED_TESTS`（依赖证据仓的测试）之一；未归类、重复、失效的名字一次全部列出并失败，`go test -list` 失败或列表为空亦失败。新增测试须在无证据仓的全新克隆中实跑核对后补入其一 |
| 门禁脚本验证 | `tests/cigate`（在临时模块夹具上执行 `run-named-tests.sh` 与 `check-test-lists.sh`，验证其接受与拒绝的各种情形；需要 `bash` 与 `go`，缺少即失败）——不读证据仓、不联网，随全量测试在 CI 执行 |
| 静态检查 | `go vet ./...`，含 `tests/e2e`（只编译不执行，无需证据仓） |
| 漏洞检查 | `.github/workflows/vulncheck.yml` 每周执行 `govulncheck`，可手动触发；不随提交运行，由发版人查看（见「[打 tag 前核对清单](#打-tag-前核对清单)」第 7 项） |
| 血缘门禁 | `GOWORK=off mise exec -- go test ./tests/e2e/...`（整包，含溯源与命名卫生）——**整包在本地发布窗口执行，CI 对该包只执行上述按名门禁（及静态检查）** |

表中由 CI 执行的命令不带 `GOWORK=off`：CI 的干净检出没有 `go.work`。本地复现这些命令时须加 `GOWORK=off`，并经 `mise exec --` 调用（见「构建命令」）。

**证据仓兄弟布局：** `tests/e2e` 的溯源类测试要求私有证据仓检出为本仓的兄弟目录（名称约定见 `tests/e2e/source_provenance_ledger_test.go` 的 `evidenceRepositoryRoot`；需要完整 git 历史，非 shallow），找不到即失败、无降级。不在兄弟位置时（如 bmad-loop 的 worktree 内），设环境变量 `WICKET_EVIDENCE_ROOT` 指向证据仓检出（必须是绝对路径，且目录内含溯源台账），例如 `WICKET_EVIDENCE_ROOT=/abs/path/to/evidence GOWORK=off mise exec -- go test ./tests/e2e/...`；变量已设但为相对路径或目录内无台账时直接失败，不回退兄弟路径。**该证据仓凭据与历史均不进入 CI**：CI 不检出证据仓，全量测试显式排除 `tests/e2e` 整包；血缘门禁整包在本地发布窗口（如发版前）执行。CI 侧对该包只按名执行 29 个无证据仓依赖的测试（见上表「按名门禁」），并由静态检查（`go vet ./...`）捕获包内 API 漂移导致的编译断裂。

**CI 与本地门禁的关系：** CI 为干净检出，不受本地工具态目录影响；本地主工作树可能含工具态伪影（例如 `.rnix/` 下的缓存文件），个别命名规范类测试的跳过目录集较窄，可能据此误伤。本地需要全量验证时，用 `git worktree add` 建干净 worktree、在兄弟位置放置证据仓（或设 `WICKET_EVIDENCE_ROOT`）后复跑上述命令（含 `GOWORK=off mise exec -- go test ./tests/e2e/...` 血缘门禁）。

## Go 工具链抬版清单

**支持策略**：wicket 只支持当前最新 Go 语言线，go.mod 的 go directive 即下游最低版本，抬线视为发布决策并记入 CHANGELOG。本清单按此执行：切换语言线时第 2 步抬 `go.mod` 的 `go` directive，即这一发布决策本身，可随发版计划暂缓（先只抬 `mise.toml`）；抬线须按第 9 步记入 `CHANGELOG.md` 的 `[Unreleased]`。

工具链声明分三处，由 `tests/protocol/dependency_floors_and_toolchain_contract_test.go` 的 `TestToolchainVersionsArePinnedToReleasesE2E` 统一守卫：`mise.toml` 的 pin（决定本地与 CI 用哪个工具链编译）、`go.mod` 的 `go` directive（发布给下游的语言版本承诺）、`go.mod` 的 `toolchain` directive。守卫中的期望值是字面量，切换语言线时它**必然转红**，这是预期行为——按本清单同步修改即可。

### 补丁版（如 1.27.3 → 1.27.4）

- **线 pin（当前 `go = "1.27"`）下无需任何改动：** mise 解析为已安装的最新 1.27.x 补丁版，守卫接受该线任意正式补丁版。本地执行 `mise install` / `mise upgrade` 取新补丁即可。
- **若改为精确 pin（如 `go = "1.27.4"`）：** 每次补丁升级都要同步改 `mise.toml`；`toolchainPinPattern` 已接受 `1.27.N` 拼写，一般无需改守卫，但须确认 `TestToolchainPinSpellings` 的用例仍覆盖所用拼写。
- 首轮验证遵守「提交前门禁」中的缓存纪律。

### 切换语言线（如 1.27 → 1.28）

按适用项修改，并在同一提交中完成：

1. **`mise.toml`**：`[tools]` 下的 `go` pin 改为新线（如 `"1.28"`）。只接受正式版，不得 pin rc/beta。
2. **`go.mod` 的 `go` directive**：改为新线（如 `go 1.28`）。这是下游可见的最低语言版本承诺，抬升它属于**发布决策**，须与发版计划一并评估；可先只抬 `mise.toml` 而保持 `go` directive 不变。
3. **`go.mod` 的 `toolchain` directive**：保持**没有该行**。`go get`、`go mod tidy` 在依赖要求更高工具链时可能自动添加 `toolchain goX.Y.Z`；若确需保留，必须是满足 `mise.toml` pin 的正式版（不得为 `go1.28rc1` 之类），否则守卫拒绝（`checkModuleToolchainDirective`）。改完用 `mise exec -- go mod edit -json` 确认输出中无 `Toolchain` 字段或其值合规。
4. **守卫字面量**（`tests/protocol/dependency_floors_and_toolchain_contract_test.go`）：以下列命令定位全部命中为准，逐处判断：

   ```bash
   grep -n '1\.27' tests/protocol/dependency_floors_and_toolchain_contract_test.go
   ```

   主要命中：
   - `toolchainPinPattern`（当前 `^1\.27(?:\.\d+)?$`）改为新线，连同它与 `toolchainSatisfiesPin` 注释中的示例；
   - `TestToolchainVersionsArePinnedToReleasesE2E` 中 pin 校验的失败消息（`want the 1.27 line ("1.27") or a released 1.27.N patch`）；
   - `TestToolchainVersionsArePinnedToReleasesE2E` 中 `go` directive 的期望值（当前 `"1.27"`）与失败消息——**仅当第 2 步确实抬了 `go.mod` 的 `go` 行时才改**；未抬则保持原值，只改上面与 pin 相关的字面量；
   - `TestToolchainPinSpellings` 的拼写表与 `toolchainSatisfiesPin` 用例表；
   - `TestModuleToolchainDirective` 的用例表（含 pin 与「他线正式版」一行）。

   `TestModuleToolchainDirectiveDecodedFromGoModEdit` 中合成探针的 `go1.27rc1` 无论切到哪条线都应被拒，可随新线更新，也可保留。
5. **README 与 docs 中的版本描述**：用下列命令定位后逐处更新：

   ```bash
   grep -rnE '1\.27' README.md docs | grep -v '^docs/conformance/'
   ```

   截至本文撰写时命中 `README.md`、`docs/index.md`、`docs/project-overview.md`、`docs/development-guide.md`（本文件）、`docs/source-tree-analysis.md`、`docs/storage-persistence-guide.md`、`docs/project-scan-report.json`。其中描述历史事件的句子（如「已由 release candidate 切至正式版 `1.27.0`」）保留原样；**`docs/conformance/*`、`docs/project-scan-report.json`（历史扫描快照）与 `CHANGELOG.md` 的旧条目属历史记录，不改。** 本清单自身的 `1.27 → 1.28` 等示例在切线时也无需改。
6. **CI 无需改**：`.github/workflows/ci.yml` 经 `jdx/mise-action` 读取 `mise.toml` 的 pin，不含硬编码 Go 版本。`tests/protocol` 中调用 go 命令处（`runCommand`）同样不含硬编码版本，无需改（台账曾提及的「三处 `exec.Command`」已不存在）。
7. **缓存纪律**：抬版后的首轮验证以 `go clean -cache` 起步或全程加 `-count=1`（见「提交前门禁」的缓存纪律）；所有命令经 `mise exec`，并以 `which go` 与 `mise which go` 自查。
8. **判别力自证**：若改写了守卫逻辑（而非仅改字面量），按「判别力自证纪律」反转一次确认转红再还原，收尾以 `git diff` 全量复核。
9. **CHANGELOG**：抬版提交须在 `CHANGELOG.md` 的 `[Unreleased]` 中记录（切换 `go` directive 属下游可见变更，须明确写出）。

## 发布

发布 tag 一经推送即被 proxy.golang.org 永久缓存（NFR13），不可改写、删除或重推。因此以下要求均为硬性要求，须在本地完成后才能推送。

### 打 tag 前核对清单

第 4–6 项的 go 命令一律加 `GOWORK=off` 前缀：主检出可能存在 `go.work`（`use ( . ../godi )`），不加时 `go build`/`go test` 会把 `github.com/gonewx/godi` 解析到本地 `../godi`，而非 `go.mod` 锁定的版本，核对的就不是将要发布的依赖组合。（外层 `go generate ./...` 加载包时同样读取 `go.work`，故第 4 项也统一加前缀；`di/root.go` 的 `//go:generate` 指令内自带的 `GOWORK=off` 只作用于生成器本身。）

1. **锁定待打 tag 的提交：** 该提交即 `origin/main` 的当前提交——`git fetch origin` 后 `git rev-parse HEAD` 等于 `git rev-parse origin/main`，且该提交在 `main` 上的 `ci` 运行已全绿（`gates` 与 `race` 两个 job）；推送 tag 不会再跑一次 CI。以下各项均在该提交上执行，核对通过后直接在其上打 tag；核对期间若出现新提交，须从本项重来。
2. **工作树干净：** `git status --porcelain` 为空。
3. **CHANGELOG 已定版：** `CHANGELOG.md` 的 `[Unreleased]` 已改为 `[X.Y.Z] - 日期` 条目（含底部链接 `[X.Y.Z]: https://github.com/gonewx/wicket/releases/tag/vX.Y.Z`），在新的 `[X.Y.Z] - 日期` 条目上方重新加一个空的 `## [Unreleased]` 标题，并把 `[Unreleased]:` 定义（位于最新 `[X.Y.Z]:` 定义行正上方）的比较基点由上一版本改为 `vX.Y.Z`，即 `[Unreleased]: https://github.com/gonewx/wicket/compare/vX.Y.Z...HEAD`；以上已随该提交合入。
4. **依赖整洁与生成零漂移：** 先执行 `GOWORK=off mise exec -- go mod tidy -diff`，须无输出；再执行 `GOWORK=off mise exec -- go generate ./...` 后 `git status --porcelain` 仍为空（同「提交前门禁」的漂移门禁）。生成器必须是 `go.mod` 中 `tool github.com/gonewx/godi/cmd/godi-gen` 指令锁定的版本——`di/root.go` 的 `//go:generate` 经 `go tool godi-gen` 调用即为该版本；不得改用 PATH 上另行安装的 godi-gen 手工生成，否则会以漂移产物发布。
5. **构建与测试全绿：** `GOWORK=off mise exec -- go build ./...`、`GOWORK=off mise exec -- go test ./...`、`GOWORK=off mise exec -- go test -tags=integration ./...`（带 `//go:build integration` 的集成测试不在 `go test ./...` 与 CI 中运行）；工具链变更后的首轮验证遵守「缓存纪律」。
6. **血缘门禁：** 在发布窗口本地执行 `GOWORK=off mise exec -- go test ./tests/e2e/...`（前提与干净 worktree 做法见「持续集成」）。
7. **漏洞检查：** 用 `gh run list --workflow vulncheck.yml --limit 1` 查看最近一次运行，须在 8 天内且成功。已过期、没有运行、工作流已被停用（公开仓库 60 天没有活动时 GitHub 会停用定时任务），或此后改过 `go.mod` 的，手动触发一次。有漏洞就升级依赖或 Go 版本；确认不影响本库的，在发版说明写明理由。
8. **第三方动作：** 对照工作流里注明的版本，用 `git ls-remote --tags https://github.com/<仓库>` 查看有无新版本。要升级的另行提交（提交哈希与版本注释一起改），并从第 1 项重来；没有安全修复的可以留到发版之后。

### 打 tag

发布 tag 一律为 annotated tag，且必须带 `-m` 消息。既有消息有两种形态：v0.1.0–v0.5.0（v0.1.3 除外）为「版本号: 摘要」（如 `v0.5.0: <摘要>`；v0.1.0、v0.1.1 另带 `wicket ` 前缀），v0.6.0 起为版本号本身；`-m "vX.Y.Z"` 与 `-m "vX.Y.Z: <摘要>"` 均可：

```bash
git tag -a vX.Y.Z -m "vX.Y.Z"
```

**禁止** 不带 `-a` 的 lightweight tag（`git tag vX.Y.Z`）。

### 推送前自查

```bash
git cat-file -t vX.Y.Z   # 必须输出 tag
```

若输出 `commit`，说明误打成了 lightweight tag：**仅限尚未推送时**，执行 `git tag -d vX.Y.Z` 后按上一步重打，再次自查通过后才推送。一旦推送，即不可纠正。

只按名推送单个 tag（`git push origin vX.Y.Z`），**禁止** `git push --tags`：它会把本地所有 tag（含误打的 lightweight tag 或临时 tag）一并推上去，且不可撤回。

### GitHub Release

tag 推送后，`.github/workflows/release.yml` 自动创建同名 GitHub Release。正文取该 tag 提交上 `CHANGELOG.md` 的 `[X.Y.Z]` 段落，所以第 3 项“CHANGELOG 已定版”必须在打 tag 前完成，否则 Release 正文只有一行 CHANGELOG 链接（workflow 会给出 warning），需手工 `gh release edit vX.Y.Z --notes-file <文件>` 补正文。只有语义版本最高的 tag 会标为 Latest，维护分支的补丁版不会抢走 Latest。推送后到 Actions 页确认 `release` 运行成功。GitHub 仓库首页的“最新版本”只看 Release，不看 tag。

### 历史例外：v0.1.3

`v0.1.3` 是 lightweight tag（`git cat-file -t v0.1.3` 输出 `commit`），其余已发布 tag 均为 annotated。它已推送并被 proxy.golang.org 永久缓存（NFR13），**不可改写、删除或重推**，作为历史例外保留。注意 `git describe`（默认只认 annotated tag）会跳过它。

## 开发工作流

### BMad Story 循环

所有功能开发遵循：`bmad-create-story` → `bmad-dev-story` → `bmad-code-review` → 合入。

### 判别力自证纪律

新增或改写守卫类测试后，须证明它真的能失败：反转被断言的条件，确认转红并给出预期消息，再还原。两条硬要求：

1. **反转配置文件前先停掉所有有写权限的 agent。** 曾发生自证期间临时改动的 `mise.toml` 中间态被写回源文件（`go@1.27.0` 被回退为 `go@1.27rc1`），靠 `git status` 才发现。
2. **收尾以 `git diff` 全量复核为准，不得只看测试绿。** 「输出看起来正常」不等于验证通过——命令因配置错误中止时也没有失败行、`(cached)` 命中也显示 `ok`、管道末端的 `tail` 退出码会掩盖前面命令的真实失败。判断依据只能是真实退出码与实际内容。

### 提交规范（Conventional Commits）

```
type(scope): description
```

- **type：** `feat`、`fix`、`refactor`、`test`、`docs`、`chore`
- **scope：** 对齐包名（`di`、`session`、`keymgmt`、`handlers`、`auth`）
- 提交信息保持功能中性，不记录过程元数据

### DI 装配修改流程

1. 修改 `di/` 中的注册代码
2. 运行 `GOWORK=off mise exec -- go generate ./...`
3. 确认 `di/container_gen.go` 已更新
4. 运行构建和测试
5. 一起提交注册代码和生成物

### 测试组织

| 级别 | 位置 | 构造方式 | 说明 |
|------|------|----------|------|
| 单元测试 | 各包 `*_test.go` | 直接构造 struct | 快速反馈 |
| 集成测试 | `test/integration/` | `di.NewRoot()` + `t.Cleanup` | 完整容器 |
| 协议回归 | `tests/protocol/` | 完整 HTTP 管道 / 一致性套件子进程 | 协议与契约回归（CI 执行） |
| 公开接口门禁 | `tests/apigate/` | 按类型信息扫描源码、解析文档示例 | 公开选项须有产品代码读取（已知未接线的登记在 `testdata/unread_options.txt`，接线后须删除登记）；文档 Go 示例所用接口须存在；README 示例须是 `examples/quickstart/main.go` 的原文；产品包不得导入 `test/` 下的测试辅助包（CI 执行） |
| 门禁脚本验证 | `tests/cigate/` | 临时模块夹具 + 脚本子进程 | CI 按名门禁与归类检查脚本的正向与负向验证（CI 执行） |
| 端到端 | `tests/e2e/` | 读本仓与证据仓 | 溯源与命名卫生（整包在本地发布窗口执行；CI 不运行整包，只按名执行其中 29 个无证据仓依赖的测试） |

**规则：**
- 单元测试和集成测试不得混用
- Mock/fake 只允许在单元测试内
- 新增测试用 table-driven（`map[string]struct{...}` + `t.Run`）
- 默认加 `t.Parallel()`（除非共享全局状态）
- 禁止 `time.Now()` / `rand.Read`，使用注入的 `clock.Clock` 与 `rand.Reader`

## 关键约束

- **`di/container_gen.go` 禁止手编** — 它是生成物
- **不引入额外外部依赖** — Go 标准库足够覆盖的场景不引第三方
- **接口放消费侧** — 不集中在 `interfaces/` 目录
- **配置通过 ServerConfig 缝注入** — 业务包不用 `os.Getenv` / 全局变量
- **导入路径一律 `github.com/gonewx/wicket/...`**
- **存储端口的错误须经 `internal/storeerr` 脱敏**（DW-614）— 存储端口（`storage` 包内全部接口、`session.Store`、`keymgmt.RecordStore`、`dynamicscheme.ProviderStore`）返回的错误，在调用处只能与 nil 比较、交给 `errors.Is` / `errors.As`，或经 `storeerr.Wrap(<常量操作名>, err)` / `storeerr.Fixed` 包装后返回、经 `storeerr.Attr(err)` 记日志（日志键 `errorType`，不记原文）；直接返回、`%w` 包装、`errors.Join`、`err.Error()` 入日志都会被 `internal/storeerr/gate_test.go` 的静态门禁拒绝。原样转发同名端口方法的装饰器自动豁免；其余确需豁免的，在报告行或端口调用行（或其上一行）写 `//storeerr:allow <理由>`，不写理由同样被拒。
- **一切命令经 `mise exec`** — PATH 上的裸 `go` 可能指向另一个版本（本项目在 1.27.0 抬升时点实测为遗留的 `1.27rc1`），直接敲 `go build` / `go test` 会用错工具链，而声明文件仍然全绿。自查：比较 `which go` 与 `mise which go` 是否一致。`tests/protocol` 的工具链守卫会断言实际运行版本满足 `mise.toml` 的 pin（`1.27` 接受任意 1.27.x 正式版，拒绝 rc），忘记 `mise exec` 时它会转红并提示。

## 常用开发任务

### 添加新端点

1. 在 `handlers/` 创建 Handler struct
2. 在 `di/dsl_core.go` 注册 Endpoint 元数据 + Handler 工厂
3. 运行 `GOWORK=off mise exec -- go generate ./...`
4. 添加集成测试到 `test/integration/handlers/`

### 添加新服务

1. 在 `services/interfaces.go` 定义接口
2. 在 `services/impl/` 实现
3. 在 `di/` 注册（选择正确生命周期）
4. 运行 `GOWORK=off mise exec -- go generate ./...`

### 添加新存储

1. 在 `storage/interfaces.go` 定义接口
2. 在 `storage/impl/` 或 `storage/memory/` 实现
3. 通过 `ServerConfig` 缝或 `di/inmemory.go` 注册
4. 在 `test/storeerrecho` 补上该端口的回显替身（`TestStorageErrorRedactionEchoStoresCoverEveryPort` 要求每个端口都有）；`storage` 包外声明的新端口还须加入 `internal/storeerr/gate_test.go` 的 `namedPorts`
5. 新增或改动的导出函数、方法只要能（经同包未导出函数）到达存储端口调用，就是脱敏门禁的「入口」：在 `internal/storeerr/testdata/entries.txt` 登记，并在该包的 `_test.go` 中用回显替身让端口失败，断言返回错误与日志不含回显内容且 `errors.Is` 可解包；不适用的写 `excluded: <理由>`。漏登、过期或悬空的登记都会使门禁失败，`STOREERR_ENTRIES=1 go test ./internal/storeerr/` 可打印按当前代码算出的登记形态
