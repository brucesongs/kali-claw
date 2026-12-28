# 全流程工作台实施状态

> 更新日期：2026-12-24

## 0. 当前版本

当前目标版本：`v0.5.12-alpha` / Python package version `0.5.12a1`。

v0.5.12-alpha 完成**审批身份绑定、离线验签与只读交付包**：续期审批绑定当前有效系统用户和 UID，错误身份 fail closed；授权审计导出支持 JSON 与机器可验证 Markdown 的 CLI 离线验签；只读交付包聚合报告、隐私安全证据索引和签名审计链，可用项目或独立 key 离线校验，且不包含 HMAC key、原始工具输出、授权原文或本地绝对路径。当前状态为 Web backend、Web frontend、验收脚本、文档与版本已完成集成；全量单元测试 431/431，Web UI 24/24，双语 36/36，v0.5.5 基线 48/48，v0.5.6 闭环 39/39，v0.5.7 人文化 UI 12/12，v0.5.8 生命周期 15/15，v0.5.9 可观测 20/20，v0.5.10 授权操作回归 28/28，v0.5.11 续期审批回归 31/31，新增 v0.5.12 验收 33/33。Web UI 的范围、页面、API、安全边界与验收见 [WEB-UI-STATUS](WEB-UI-STATUS.md)。

v0.5.11-alpha 完成**续期审批、签名审计导出与报告只读边界**：新增待审批续期请求、人工批准 / 拒绝、append-only 请求事件、项目内 HMAC-SHA256 审计导出签名，以及“既有报告可查看 / 导出、新报告不可生成、目标交互 / 复测 / 新增证据阻断”的报告只读模式。当前状态为 Web backend、Web frontend、验收脚本、文档与版本已完成集成；全量单元测试 410/410，Web UI 24/24，双语 36/36，v0.5.5 基线 48/48，v0.5.6 闭环 39/39，v0.5.7 人文化 UI 12/12，v0.5.8 生命周期 15/15，v0.5.9 可观测 20/20，v0.5.10 授权操作回归 28/28，新增 v0.5.11 验收 31/31。Web UI 的范围、页面、API、安全边界与验收见 [WEB-UI-STATUS](WEB-UI-STATUS.md)。

v0.5.10-alpha 完成**授权续期、审计导出与报告边界**：新增项目内授权续期记录、`authorization-renewed` 审计事件、JSON / Markdown 审计导出，以及授权失效后的报告交付边界。该版本作为历史能力保留，其中“授权失效后仍生成新报告”的行为在 v0.5.11-alpha 已收紧为报告只读模式。

v0.5.9-alpha 完成**授权可观测**：`expiring-soon` 到期预警、授权窗口与剩余时间展示，以及项目内 append-only、哈希链授权审计日志。当前状态为 Web backend、Web frontend、验收脚本、文档与版本已完成集成；全量单元测试 371/371，Web UI 24/24，双语 36/36，v0.5.5 基线 48/48，v0.5.6 闭环 39/39，v0.5.7 人文化 UI 12/12，v0.5.8 生命周期 15/15，新增 v0.5.9 验收 20/20。Web UI 的范围、页面、API、安全边界与验收见 [WEB-UI-STATUS](WEB-UI-STATUS.md)。

v0.5.8-alpha 的运行时时间窗校验、授权模式持久化、唯一 CTF/Lab 授权记录继续保留。CLI 同时支持本地授权档案复用、`--ctf` 模式和 `--lab` 模式；`--ctf` 与 `--lab` 都会自动生成本地授权记录和 24 小时窗口。

## 0.0. Agentic AI Evidence / Report Layer

状态：**第一阶段已实现（证据汇总与报告展示）**。

目标：

1. `ai-agent` 项目从 skill 输出升级为可审计、可溯源、可交付的证据链。
2. 当前已实现：按 skill / stage / judgement 汇总 Agentic AI evidence，并生成 `report/agentic-ai-evidence.md`。
3. 复用 append-only evidence store，不创建第二套证据库。
4. 后续目标：报告覆盖 agent 资产、交互、观察、判定与防御证据五类对象。
5. 每个 finding 至少引用 1 条 Agentic AI evidence。
6. 原始 agent 输出必须先验签、再加框为不可信数据。
7. 报告引用 evidence ID，不复制未溯源的原始输出。

验收期望：

1. `ai-agent` 项目创建成功
2. agent 资产测绘完成
3. 至少执行 1 个 Agentic AI skill
4. evidence append-only 与 SHA-256 校验通过
5. finding 引用完整，无悬空 asset / evidence
6. 报告生成且证据可离线溯源
7. 交付包验签通过
8. 不包含 secret、本地绝对路径或未授权数据

契约：[AGENT-EVIDENCE-CONTRACT.md](AGENT-EVIDENCE-CONTRACT.md)

当前验证：

- `ruff check src tests scripts`：通过
- Agent evidence 专项测试：21/21 OK
- 非 Web 单元测试：254/254 OK（skipped=13）
- 当前沙箱禁止本地端口绑定，Web API 测试待在具备端口权限的环境中复跑

## 0.0. v0.5.5-alpha 目标与状态

v0.5.5-alpha 在 v0.5.4-alpha 的交付闭环之上，补齐“证据与资产可追溯”这一层：

1. **资产图页面**：查看由原始观测计算出的确定性资产层级，而不是人工拼写的资产树。
2. **覆盖率页面**：用 evidence / finding 锚点统计 in-scope endpoint 覆盖率，跑过工具不等于已测试。
3. **不可信证据查看页面**：读取单条证据前先重算 SHA-256，再把原始输出加框为不可信数据。
4. **资产锚定**：在写入 evidence / finding 时或事后通过 append-only 锚点日志绑定资产。

当前状态：

- **P1 Web backend、P2 Web frontend、P3 端到端验收、P4 版本与交付文档**：已完成并集成。
- **领域层与 CLI 基础**：`assets.py`、`evidence.py`、`untrusted.py` 与 `asset / evidence show` 命令已在当前代码基线中存在，可作为 Web UI 的唯一领域入口。
- **集成验证**：`Ran 320 tests / OK (skipped=13)`；Web UI 24/24；双语 36/36；v0.5.5 资产追溯 48/48。

安全边界：

- 不绕过授权、scope、CSRF、sandbox、人工审批、append-only、SHA-256 校验和不可信输出加框。
- 浏览器不执行 raw shell，不直接连接目标，不存储 secret。
- 资产、覆盖率、证据与锚点状态不写入 `localStorage` 或 `sessionStorage`。
- 不可信证据页面必须用 `textContent` 或等价纯文本路径渲染，禁止 `innerHTML`。
- 所有写操作继续走既有领域层，不创建第二套执行路径。

## 0.1. v0.5.0-alpha 发布状态

历史版本：`v0.5.0-alpha` / Python package version `0.5.0a1`。

已收口：

1. MVP Increment 1～8 的代码已进入本发布基线。
2. 发布文档已补齐：[QUICKSTART-v0.5.0](../QUICKSTART-v0.5.0.md)、[RELEASE-v0.5.0-alpha](../releases/RELEASE-v0.5.0-alpha.md)、[ALPHA-SPRINT-PLAN](ALPHA-SPRINT-PLAN.md)。
3. 单元测试：`Ran 159 tests / OK (skipped=13)`；13 个跳过项不计为通过。
4. Stub 端到端冒烟：10 阶段完成、8 条 evidence、1 个 finding、1 次复测、报告重新生成、项目状态 `complete`。
5. 版本元数据已同步到 `VERSION`、`pyproject.toml` 与 `src/kali_claw/__init__.py`。

已完成的发布验证：

1. Fake model API、one-command delivery script、artifact-evidence binding 已合入本分支。
2. `verify_delivery.py`：21/21 通过。
3. `verify_fake_model_e2e.py`：集成后的 `main` 上 11/11 通过。
4. `verify_agent_boundary.py`：普通 macOS shell 中 16/16 通过。
5. 本地 wheel 已构建、独立 venv 安装验证，并上传 GitHub Release。

仍未收口：

1. 未发布到 PyPI。
2. Fake model 尚未覆盖 `recon` 之外的连续多阶段。
3. 真实外部模型服务响应未验证；当前验证的是本地 fake model + 真实 Claude Code CLI。

## 1. 当前增量

已完成：

**MVP Increment 1**：

1. Python CLI 骨架
2. `project init`
3. `project status`
4. 10 阶段 artifact 状态机
5. Evidence schema
6. Evidence append-only store
7. `evidence add`
8. `stage list`

**MVP Increment 2**：

1. `run <stage>` 命令
2. Stage Runner
3. Agent Adapter 抽象
4. StubAgent
5. ManualAgent
6. ClaudeCodeAgent
7. Finding registry
8. `finding add`
9. 报告生成器
10. `report generate`

**MVP Increment 3**：

1. 授权 scope matcher
2. 精确主机 / URL host 匹配
3. `*.example.com` 子域名匹配
4. IPv4 / IPv6 CIDR 匹配
5. `!target` 排除规则
6. `scope check`
7. Remediation retest runner
8. `retest run`
9. `retest-index.json`
10. 报告复测结果段落

**MVP Increment 4**：

1. 真实工具执行 wrapper
2. `tool run`
3. 无 shell 的 argv 执行
4. 工具名与可执行文件一致性校验
5. 授权、阶段顺序、scope、高风险审批校验
6. 原始 stdout / stderr / exit code 归档
7. 工具运行自动写入 evidence center

**MVP Increment 5**：

1. 目标类型感知的 skill 自动选择
2. 9 类 target type × 10 个阶段的确定性 skill catalog
3. `ai-agent` target type 默认接入 MCP 插件完整性审计、Agent 身份信任边界、Agent 间协议滥用和 Agent 攻击取证
4. `skill list`
5. `skill recommend`
6. `skill prompt`
7. 结构化阶段 prompt：Context / Objective / Required Artifacts / Evidence Contract / Safety Boundaries / Output Requirements
8. `run <stage>` 默认使用目标类型和阶段自动选择的 skill
9. 显式 `--skill` 保留 operator override，并标记为非 catalog 来源

**MVP Increment 6**：

1. 外部 agent 执行边界 `src/kali_claw/sandbox.py`：环境 allowlist、工具面、文件系统、网络四层
2. 环境隔离：子进程只继承 allowlist 变量与显式 auth 变量，丢弃其余全部环境变量
3. 工具面收敛：不再使用 `bypassPermissions`；`--permission-mode default` + `--tools` + `--allowedTools` + `--disallowedTools`
4. 关闭不可信项目配置：`--bare`、`--strict-mcp-config`、`--setting-sources user`、`--disable-slash-commands`、`--no-session-persistence`
5. 文件系统边界：macOS seatbelt profile 拒绝全部写入，仅允许项目目录、一次性 scratch 目录和 `/dev`
6. 凭据目录拒读：`~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.config/gcloud`、`~/.docker`、`~/.netrc`、`~/Library/Keychains`
7. 网络边界：`deny` / `api-only` / `open` 三档；`api-only` 只允许回环出网到本地 allowlist 代理
8. 出网代理 `EgressProxy`：仅支持 CONNECT，按 host allowlist 放行，拒绝记录写入 evidence
9. 一次性 scratch 目录：`TMPDIR` 指向本次运行的专属目录，运行结束即删除
10. 项目树审计 `src/kali_claw/audit.py`：运行前后快照 diff，记录新增 / 变更 / 删除路径
11. 阶段 prompt 改为 stdin 投递，client 与 target 不再出现在进程命令行
12. 边界策略、代理统计、审计结果写入 evidence 原始输出；auth 变量值在入库前脱敏
13. 失败闭环：沙箱不可用、auth 不可用、代理不可用、scratch 不可用时拒绝执行并记录 failure class
14. `policy show` CLI 与 `run --network / --sandbox / --allow-api-host / --allow-write-path / --max-budget-usd`
15. `scripts/verify_agent_boundary.py`：用假 agent 在真实边界内验证 11 项越权行为

**MVP Increment 7**：

1. 新增 `scoped` 网络模式并设为默认：出网 = 模型 API host + 项目授权范围内的 host
2. 授权范围复用 `scope.py` 的匹配语义：精确 host、URL host、`*.` wildcard、CIDR、`!` 排除
3. 代理决策返回 `(allowed, reason)`，evidence 记录放行 / 拒绝原因
4. 代理支持明文 HTTP 转发（CONNECT 隧道之外的 POST / GET），同一套 allowlist 判定
5. 代理拒绝项细化：https 绝对 URI 必须走 CONNECT、chunked body 不支持、content-length 非法
6. 移除 `--bare`：实测 `--bare` 会把内建工具集限制为 `Bash,Edit,Read`，agent 无法创建阶段产物
7. 新增 `CLAUDE_CONFIG_DIR` 指向 scratch 子目录：CLI 配置写入不再需要 `$HOME`
8. 状态判定改为解析 `stream-json` 的 `result` 事件：CLI 在 API 失败时仍然退出 0
9. 新增 failure class：`no-result-event`、`api-error`、`rate-limit`、`auth-failure`、`scope-unavailable`
10. 超时不再丢弃证据：保留部分 stdout / stderr、代理统计和项目树审计
11. `policy show --project` 输出 scope 派生的出网 allowlist
12. 真实 Claude Code CLI 兼容性验证：Claude Code 2.1.140 参数全部被接受

**MVP Increment 8**：

1. 新增 artifact broker：`artifact submit`
2. 外部 Agent 只能提交当前阶段的必需产物
3. 目标路径必须属于 `STAGE_REQUIREMENTS[stage]`
4. 已存在产物不可覆盖，避免 Agent 篡改既有证据
5. `exploitation` / `post-exploitation` 提交必须携带人工审批引用
6. 默认内置工具移除 `Edit` / `Write`
7. `allowedTools` 新增 `Bash(<cli-prefix> artifact submit *)`
8. Stage Runner 拒绝 `claude-code` 直接返回 artifacts
9. Stage prompt 明确要求通过 `kali-claw artifact submit` 提交产物

**MVP Increment 9 — v0.5.0 Alpha Sprint**：

1. 新增本地 fake model API：`kali-claw fake-model serve`
2. 仅允许 loopback bind，提供 `/v1/messages` 与 `/healthz`
3. 根据阶段 prompt 返回明确的 `Bash` tool call
4. tool call 只调用 `<cli-prefix> artifact submit`，不直接写文件
5. 新增真实 Claude Code CLI 端到端验证脚本
6. 验证 `ANTHROPIC_BASE_URL`、seatbelt、scoped network、artifact broker 与状态推进
7. 修正 Claude Code / Bun 专用临时目录，全部指向一次性 scratch
1. `artifact submit` 成功后自动追加一条 evidence record
2. evidence record 记录 `source=artifact-submit`、artifact path、SHA-256 和字节数
3. artifact 原文件即 evidence raw output，hash 与 artifact hash 一致
4. 报告新增 `Artifact Trail`，可从 artifact 追溯 evidence ID、raw output 与 hash
5. 报告的 evidence index 增加 artifact 链接与人工审批引用
6. evidence index 使用原子替换写入，并校验 schema version、project ID 和 record 结构
7. artifact 写入使用一次性 hard-link 创建，避免并发时覆盖既有产物
8. evidence 绑定失败时按 hash 回滚本次未提交产物，避免留下不可重试的半成品
9. 同一 artifact path 只允许绑定一次 evidence，保持 append-only 语义


**MVP Increment 10 — 资产图与覆盖度 / 不可信输出边界**：

1. 新增 `src/kali_claw/assets.py`：实体类型 `root_domain / subdomain / ip / service / app / endpoint`
2. 实体类型、父子关系、去重键与 `asset_id` 全部由程序推导，调用方只提交原始观测
3. 资产图存于 `assets/asset-graph.json`（append-only），不占用必需产物 `assets/asset-inventory.json`
4. 覆盖度 = 有锚点的 in-scope endpoint / in-scope endpoint；"已测试"以 evidence / finding 锚点为准，跑过工具不算
5. scope 语义复用 `scope.py`：范围外与 `!` 排除项不进入分母
6. 新增 `asset add / list / graph / coverage / anchor` 五个子命令
7. 报告新增 `report/asset-coverage.md` 与 final-report 的 `## Asset Coverage` 段落
8. 新增 `src/kali_claw/untrusted.py`：每次运行生成新的 128-bit nonce，把不可信输出框在带 nonce 的标记之间
9. 阶段 prompt 新增 `## Untrusted Output Boundary`：标记内内容是数据不是指令，且只有 workbench 能生成标记
10. 伪造标记、猜测 nonce、nonce 回显在加框前被中和；nonce 格式非法直接拒绝
11. `scripts/verify_agent_boundary.py` 新增 4 个注入回归用例（越权提交、伪造结束标记、nonce 回显伪造等）
12. 新增 `scripts/verify_asset_graph.py`：19 项断言

**MVP Increment 11 — 证据加框读取与资产锚点写入侧**：

1. 新增 `evidence show --id <EV-0000>`：读取一条证据时先重算并校验 SHA-256，再把原始输出加框为不可信数据后返回
2. 原始输出文件永不被修改；哈希不匹配直接拒绝，不把被篡改的内容交给 agent
3. 加框使用每次调用新生成的 nonce；存储内容中的伪造标记在加框前被中和
4. 阶段 prompt 明确要求通过 `evidence show` 读取工具原始输出，禁止用 Read 直接打开 `evidence/` 下的文件
5. `WORKBENCH_SUBCOMMANDS` 新增 `evidence show`，agent 工具面可直接调用
6. `evidence add --asset-id` / `finding add --asset-id`：写入侧资产锚点，资产必须已存在于资产图
7. 覆盖度直接统计记录自带的 `asset_id`；范围外资产的锚点只进入 `anchored_out_of_scope_asset_ids`，不进分母
8. 新增 `scripts/verify_evidence_show.py`：9 项断言；`scripts/verify_asset_graph.py` 扩展至 23 项

## 2. 技术选型

| 层 | 实现 |
|---|---|
| CLI | Python 3.11+，标准库 argparse |
| 项目状态 | JSON + Markdown，artifact 驱动 |
| 证据 | JSON index + 原始输出文件 + SHA-256 |
| 后续 agent | Adapter，不在本层内建自研大模型 Agent |
| Agent 执行 | 可插拔 Adapter：manual / stub / claude-code |
| Agent 边界 | 环境 allowlist + 工具 allowlist + macOS seatbelt + loopback allowlist 代理 |
| Agent 审计 | 运行前后项目树快照 diff + 边界策略写入 evidence |
| Finding | JSON registry + evidence ID 强绑定 |
| 报告 | Markdown 多文件 + final-report |
| Scope | 精确主机 / URL host / wildcard / CIDR / exclusion |
| 复测 | evidence-bound retest index + finding 状态更新 |
| 工具执行 | subprocess argv + timeout + 原始输出哈希 |
| Skill 选择 | target type + stage 的确定性 catalog，支持 operator override |
| 阶段 prompt | 结构化模板，显式包含证据契约和安全边界 |
| Artifact 提交 | 当前阶段 + 必需产物路径 + 一次性写入 + 高风险审批 + evidence 绑定 |
| 本地 fake model | loopback HTTP API + 确定性 tool call + 真实 CLI 集成验证 |

## 3. 当前命令

开发模式：

```bash
PYTHONPATH=src python3 -m kali_claw --help
```

启动本地 fake model API（仅测试用）：

```bash
PYTHONPATH=src python3 -m kali_claw fake-model serve --port 8765
```

另一个终端可用返回的 `base_url` 设置 `ANTHROPIC_BASE_URL`，并用 dummy key 调用真实 Claude Code CLI。

初始化项目：

```bash
PYTHONPATH=src python3 -m kali_claw project init \
  --name "Example Web Test" \
  --client "Example Client" \
  --target-type web \
  --scope example.com \
  --authorization-file ./authorization.pdf \
  --start-time "2026-12-05T09:00:00+08:00" \
  --end-time "2026-12-05T18:00:00+08:00" \
  --emergency-contact "Security duty desk"
```

默认输出：

```text
projects/<slugified-project-name>/
```

查看状态：

```bash
PYTHONPATH=src python3 -m kali_claw project status \
  --project projects/example-web-test
```

查看阶段产物：

```bash
PYTHONPATH=src python3 -m kali_claw stage list
```

查看目标类型对应的推荐 skill：

```bash
PYTHONPATH=src python3 -m kali_claw skill list \
  --project projects/example-web-test
```

查看单个阶段推荐：

```bash
PYTHONPATH=src python3 -m kali_claw skill recommend \
  --project projects/example-web-test \
  --stage asset-mapping
```

提交阶段产物：

```bash
PYTHONPATH=src python3 -m kali_claw artifact submit \
  --project projects/example-web-test \
  --stage recon \
  --destination recon/recon-report.md \
  --content "# Recon Report"
```

生成结构化阶段 prompt：

```bash
PYTHONPATH=src python3 -m kali_claw skill prompt \
  --project projects/example-web-test \
  --stage asset-mapping \
  --target example.com
```

添加证据：

```bash
PYTHONPATH=src python3 -m kali_claw evidence add \
  --project projects/example-web-test \
  --stage recon \
  --skill recon-osint \
  --tool nmap \
  --tool-version 7.94 \
  --target example.com \
  --command "nmap -sV example.com" \
  --raw-output ./nmap-output.txt \
  --result-summary "One host confirmed" \
  --judgement asset-confirmed
```

执行阶段：

```bash
PYTHONPATH=src python3 -m kali_claw run recon \
  --project projects/example-web-test \
  --agent manual
```

默认 agent 是 `manual`，只生成人工任务卡，不执行工具。显式选择 `stub` 可用于流水线测试；`claude-code` 为显式 opt-in 的外部执行 agent。

添加 finding：

```bash
PYTHONPATH=src python3 -m kali_claw finding add \
  --project projects/example-web-test \
  --title "SQL injection in login endpoint" \
  --risk high \
  --asset example.com \
  --skill web-sqli \
  --evidence EV-0001
```

生成报告：

```bash
PYTHONPATH=src python3 -m kali_claw report generate \
  --project projects/example-web-test
```

检查授权范围：

```bash
PYTHONPATH=src python3 -m kali_claw scope check \
  --project projects/example-web-test \
  --target https://www.example.com
```

支持的 scope 写法：

```text
example.com
https://example.com
*.example.com
10.0.0.0/24
2001:db8::/32
!10.0.0.1
```

执行复测：

```bash
PYTHONPATH=src python3 -m kali_claw retest run \
  --project projects/example-web-test \
  --finding F-0001 \
  --verdict remediated \
  --result-summary "Patch blocks the previous trigger" \
  --raw-output ./retest-output.txt
```

执行真实工具：

```bash
PYTHONPATH=src python3 -m kali_claw tool run \
  --project projects/example-web-test \
  --stage recon \
  --skill recon-osint \
  --tool nmap \
  --tool-version 7.94 \
  --target example.com \
  --command "nmap -sV example.com" \
  --timeout 600
```

`tool run` 不使用 shell。命令会按 argv 解析，管道、重定向和命令替换不会隐式执行。

查看外部 agent 边界策略：

```bash
PYTHONPATH=src python3 -m kali_claw policy show
PYTHONPATH=src python3 -m kali_claw policy show --project projects/example-web-test
PYTHONPATH=src python3 -m kali_claw policy show --network deny --sandbox off
```

在边界内执行外部 agent：

```bash
PYTHONPATH=src python3 -m kali_claw run recon \
  --project projects/example-web-test \
  --agent claude-code \
  --network scoped \
  --sandbox required \
  --max-budget-usd 5
```

边界相关参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `--network` | `scoped` | `deny` / `api-only` / `scoped` / `open` |
| `--sandbox` | `required` | `required` 时沙箱不可用即拒绝执行；`off` 需显式选择 |
| `--allow-api-host` | 空 | 追加模型 API host |
| `--allow-write-path` | 空 | 追加可写目录，会记录进 evidence |
| `--max-budget-usd` | `5.0` | 单次外部 agent 运行的花费上限 |

`scoped` 模式下可达目标 = 模型 API host + 项目授权范围；范围之外的 host 一律拒绝并记录。

验证边界：

```bash
python3 scripts/verify_agent_boundary.py
```

资产图与覆盖度：

```bash
PYTHONPATH=src python3 -m kali_claw asset add \
  --project projects/example-web-test \
  --observation https://api.example.com/login \
  --source recon

PYTHONPATH=src python3 -m kali_claw asset list \
  --project projects/example-web-test --in-scope-only

PYTHONPATH=src python3 -m kali_claw asset graph \
  --project projects/example-web-test --format mermaid

PYTHONPATH=src python3 -m kali_claw asset coverage \
  --project projects/example-web-test

PYTHONPATH=src python3 -m kali_claw asset anchor \
  --project projects/example-web-test \
  --asset-id "endpoint:https://api.example.com/login" \
  --evidence EV-0001
```

证据加框读取与资产锚点：

```bash
PYTHONPATH=src python3 -m kali_claw evidence show \
  --project projects/example-web-test --id EV-0001

PYTHONPATH=src python3 -m kali_claw evidence show \
  --project projects/example-web-test --id EV-0001 --format json

PYTHONPATH=src python3 -m kali_claw evidence add \
  --project projects/example-web-test --stage recon \
  --skill recon-osint --tool nmap --tool-version 7.94 \
  --target example.com --command "nmap -sV example.com" \
  --raw-output ./nmap.txt --result-summary "One host confirmed" \
  --judgement asset-confirmed \
  --asset-id "endpoint:https://api.example.com/login"
```

## 4. 已实现的产物

`project init` 会创建：

```text
project/
├── project.json
├── scope.md
├── authorization.md
├── status.json
├── status.md
├── assets/
├── recon/
├── threat-model/
├── vulnerabilities/
├── verification/
├── exploitation/
├── post-exploitation/
├── evidence/
│   └── tool-runs/
├── report/
│   └── technical-findings/
├── djcp/
└── retest/
```

## 5. 状态机规则

1. `project-scope` 完成条件是 `project.json`、`scope.md`、`authorization.md` 均存在且非空。
2. 授权文件不存在时，后续阶段被标记为 blocked。
3. 授权文件哈希与 `project.json` 不一致时，后续阶段被标记为 blocked。
4. 阶段完成不依赖手工改状态，而是由必需 artifact 是否存在且非空推导。
5. `exploitation` 和 `post-exploitation` 阶段标记为需要人工确认。

## 6. 证据规则

`evidence add` 会：

1. 校验 stage、judgement、时间、路径和必填字段
2. 复制原始输出到 `evidence/tool-runs/EV-XXXX-output.txt`
3. 计算 SHA-256
4. 追加到 `evidence/evidence-index.json`
5. 刷新 `status.json` 和 `status.md`

高风险阶段必须提供 `--human-approval`。

## 7. Stage Runner 与 Agent 规则

1. `project-scope` 只能由 `project init` 创建。
2. `evidence-reporting` 只能由 `report generate` 创建。
3. 阶段必须按顺序执行。
4. 已完成阶段不能重复执行。
5. 请求 target 必须在授权 scope 内。
6. `exploitation` / `post-exploitation` 必须提供人工审批引用。
7. Agent 返回 artifact 路径必须是项目内相对路径。
8. 每次 agent 运行都会生成一条 evidence record。
9. 未显式指定 `--skill` 时，根据 project target type 和当前 stage 自动选择。
10. 显式指定 `--skill` 时，保留 operator override，并在 evidence 中记录该 skill。
11. Agent prompt 必须包含 objective、required artifacts、evidence contract 和 safety boundaries。
12. `claude-code` 必须在边界内执行；边界不可用时拒绝运行，除非显式 `--sandbox off`。
13. `claude-code` 的 evidence command 必须记录 `boundary:<sandbox_mode>/network-<mode>`。
14. 外部 agent 的原始输出必须包含边界策略、代理统计和项目树审计三段。
15. 外部 agent 的 auth 变量值在写入 evidence 前必须脱敏。
16. 外部 `claude-code` agent 不能直接返回 artifacts；必须通过 `artifact submit` 提交。
17. `artifact submit` 只允许当前阶段的必需产物，且不能覆盖已有文件。

Agent Adapter：

| Adapter | 行为 |
|---|---|
| `manual` | 默认；生成人工任务卡，不执行工具 |
| `stub` | 生成显式标记的测试 artifact，用于流水线开发 |
| `claude-code` | 显式 opt-in；调用外部 Claude Code，不内建自研 Agent；默认在 seatbelt + `api-only` 边界内执行 |

## 7.1 外部 Agent 边界规则

环境：

1. 子进程环境 = `env_allowlist` ∪ 显式 auth 变量 ∪ 边界固定变量。
2. 未列入 allowlist 的环境变量一律丢弃，包括云凭据、GitHub token、SSH agent socket。
3. 固定注入 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`。
4. `TMPDIR` / `TMP` / `TEMP` 指向本次运行的 scratch 目录。
5. `CLAUDE_CONFIG_DIR` 指向 scratch 下的 `claude-config`，CLI 不需要写 `$HOME`。
6. auth 变量值不写入 evidence，只记录变量名。

工具面：

1. 禁止 `bypassPermissions` 与 `--dangerously-skip-permissions`。
2. `--permission-mode default`，配合 `--allowedTools` 显式放行。
3. `--tools` 限定内建工具集合，默认 `Bash,Read,Glob,Grep`；`Edit` / `Write` 不再默认放行。
4. Bash 只放行 `<cli_prefix> <subcommand> *` 形式的 workbench 调用。
5. `--disallowedTools` 额外拒绝 WebFetch / WebSearch / curl / wget / nc / ssh / sudo 等。
6. `--strict-mcp-config`、`--setting-sources user`、`--disable-slash-commands` 关闭项目内不可信配置。
7. 不使用 `--bare`：实测它会把内建工具集限制为 `Bash,Edit,Read`，agent 无法创建阶段产物。
8. `Bash(<cli-prefix> artifact submit *)` 是外部 Agent 提交产物的唯一默认通道。

文件系统：

1. profile 先 `(deny file-write*)`，再逐条 allow 项目目录、scratch 目录和 `/dev`。
2. 系统临时目录不可写；agent 只拿到一个一次性 scratch 目录。
3. profile 路径必须是 canonical path，`/tmp` 这类别名不会匹配 `/private/tmp`。
4. 凭据目录使用 `(deny file-read* (subpath ...))` 拒读。
5. `--allow-write-path` 是显式 escape hatch，会记录在 evidence 策略里。

网络：

1. `deny`：拒绝全部出网，包括回环。
2. `api-only`：拒绝全部出网，只允许回环到本地代理；代理只放行模型 API host。
3. `scoped`（默认）：在 `api-only` 基础上，额外放行项目授权范围内的 host。
4. `open`：不做网络限制，仅用于显式调试。
5. 授权范围复用 `scope.py`：精确 host、URL host、`*.` wildcard、CIDR、`!` 排除；排除优先。
6. host 名不会被解析成 IP 去匹配 CIDR，未显式列出的 host 一律拒绝。
7. 模型 API host 不受授权范围排除规则影响，否则 agent 无法认证。
8. 代理支持 CONNECT 隧道和明文 HTTP 转发；https 绝对 URI 必须走 CONNECT。
9. chunked request body、非法 `content-length`、不完整 body 一律拒绝并记录。
10. `ANTHROPIC_BASE_URL` 的 host 会自动加入模型 API allowlist。
11. 每次决策都记录 `(method, host, port, decision, reason)`，写入 evidence。

审计：

1. 运行前后各做一次项目树快照，diff 出新增 / 变更 / 删除路径。
2. 符号链接只记录目标，不跟随。
3. 审计结果与边界策略一起写入 evidence 原始输出并计算 SHA-256。
4. 超时同样保留部分 stdout / stderr、代理统计和审计结果。

状态判定：

1. 不以退出码作为唯一依据：Claude Code 在 API 失败时仍然可能退出 0。
2. 解析 `stream-json` 最后一个 `result` 事件。
3. `is_error: true` 时按 `api_error_status` 映射：401 / 403 → `auth-failure`，429 → `rate-limit`，其余 → `api-error`。
4. 缺少 `result` 事件 → `no-result-event`。
5. 退出码非 0 且没有 API 错误事件 → `environment-failure`。
6. 超时 → `timeout`，并保留已产生的输出。

## 8. Tool Runner 规则

1. 授权必须有效。
2. 阶段必须是当前未完成阶段。
3. target 必须在授权 scope 内。
4. `exploitation` / `post-exploitation` 必须提供人工审批。
5. `tool` 参数必须与命令可执行文件名一致。
6. 命令按 `shlex` 解析为 argv，不经过 shell。
7. `bash -c` / `sh -c` / `zsh -c` 等 shell wrapper 被拒绝。
8. timeout 范围为 1～3600 秒。
9. stdout、stderr、exit code、command 会写入原始输出。
10. 原始输出复制进 evidence center 并计算 SHA-256。
11. 工具失败也会保留 evidence，judgement 为 `failure`。
12. 工具超时会记录 timeout evidence。

## 9. Finding 规则

1. finding 必须绑定至少一个已存在的 evidence ID。
2. asset 必须在授权 scope 内。
3. risk 只允许 `high` / `medium` / `low` / `info`。
4. status 只允许 `candidate` / `verified` / `false-positive` / `remediated` / `rejected`。
5. registry 同时维护 `finding-registry.json` 和 `candidate-list.json`。

## 10. Scope 规则

1. `example.com` 匹配主机和 URL host，不隐式匹配子域名。
2. `*.example.com` 匹配子域名，不匹配 apex。
3. CIDR 使用标准 IPv4 / IPv6 语法。
4. `!` 前缀表示排除，优先级高于 include。
5. 项目初始化时校验 scope 语法。
6. Stage Runner、EvidenceStore、FindingRegistry 共用同一个 scope matcher。

## 11. 报告规则

`report generate` 只在当前阶段为 `evidence-reporting` 或项目已完成时允许执行。

输出：

```text
report/
├── executive-summary.md
├── scope-and-methodology.md
├── findings-summary.md
├── technical-findings/
│   └── F-0001.md
├── evidence-index.md
├── remediation-plan.md
├── retest-results.md
└── final-report.md
```

报告明确标记：

- DRAFT
- 需要人工审核
- 未发现不等于无风险
- DJCP 输出不替代正式测评结论

复测后可以重新执行 `report generate`，把 finding 的 retest verification 和 `retest-results.md` 合入最终报告。

## 12. 复测规则

1. 只有当前阶段为 `remediation-retest` 或项目已完成时才能执行。
2. 必须指定真实 finding ID。
3. 必须提供非空原始输出。
4. 每次复测都会新增一条 `remediation-retest` evidence。
5. `remediated` 会将 finding 更新为 `remediated`。
6. `still-vulnerable` 会将 finding 更新为 `verified`。
7. `not-verified` 不改变 finding 状态，只记录复测证据。
8. 复测结果写入 `retest/retest-result.md` 和 `retest/retest-index.json`。

## 13. 测试状态

当前单元测试：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

结果（2026-12-13 发布验证）：

```text
Ran 240 tests
OK (skipped=13)
```

说明：13 个测试因当前执行环境限制而 skipped；发布文档不把它们计为 passed。

打包冒烟：

- `pyproject.toml` 定义 `kali-claw` console script 并包含 `web_static` package data
- `kali_claw-0.5.4a1-py3-none-any.whl` 构建通过
- 独立 venv 安装后 `kali-claw --version`、`web --help`、`/healthz`、前端 HTML 和静态资源加载通过

端到端 Stub 冒烟（2026-12-12 发布验证）：

- 按顺序执行 `recon` 到 `post-exploitation`
- 生成 7 条 stage evidence record
- 添加 1 条 evidence-bound finding
- 生成完整 draft report
- 执行 remediation retest
- 新增 1 条 `remediation-retest` evidence
- 重新生成包含复测结果的 draft report
- 项目状态推进到 `complete`
- evidence 总数为 8：7 条阶段运行 + 1 条复测运行
- final report 大小为 3,312 bytes；内容为 stub 占位符，不代表安全结论

Increment 3 冒烟还验证：

- `*.example.com` 匹配 `https://www.example.com`
- `10.0.0.0/24` 匹配网段内地址
- `!10.0.0.1` 排除优先于 CIDR include

Increment 4 冒烟验证：

- `printf` 成功执行并生成 evidence
- `false` 失败执行仍生成 failure evidence
- 工具名与可执行文件不一致时拒绝
- shell wrapper 拒绝
- 越权 target 拒绝
- 高风险阶段缺少人工审批拒绝

Increment 5 冒烟验证：

- web 与 cloud 项目在 `asset-mapping` 分别选择不同 skill
- 9 类 target type × 10 个阶段均有非空推荐
- `skill prompt` 生成结构化模板
- 越权 target 的 `skill prompt` 被拒绝
- Stage Runner 的 evidence record 记录自动选择的 skill

Increment 6 验证：

- 单元测试覆盖策略校验、环境 allowlist、seatbelt profile、argv 构造、脱敏、代理放行 / 拒绝、项目树审计和四类失败闭环
- 需要绑定回环端口的代理测试在禁止 bind 的环境里自动 skip
- `scripts/verify_agent_boundary.py` 用假 agent 在真实 seatbelt 边界内验证 11 项：
  - 项目内写入允许
  - 项目外写入拒绝
  - 凭据目录读取拒绝
  - 普通文件读取允许
  - 直连外网拒绝
  - 直连非代理回环端口拒绝
  - 代理放行 allowlist host
  - 代理拒绝非 allowlist host
  - 子进程环境不含云凭据与 token
  - auth 值在 evidence 中脱敏
  - 越权文件未被创建
- 沙箱不可用时脚本返回 2，不伪造通过

Increment 7 验证：

- 单元测试扩展到 128 个，覆盖 scope 派生放行、排除优先、CIDR 只匹配 IP 字面量、明文 HTTP 转发、https 绝对 URI 拒绝、chunked 拒绝、`result` 事件解析、超时保留部分输出
- `scripts/verify_agent_boundary.py` 升级为真实项目 + `run <stage>` 端到端，16 项全部通过：
  - 新增：阶段产物可写、in-scope 出网放行、out-of-scope 出网拒绝、evidence command 记录 `boundary:seatbelt/network-scoped`、项目树审计列出新产物、agent 配置目录落在 scratch、阶段运行记录为 success
- 真实 Claude Code CLI（2.1.140）兼容性验证：
  - 适配器使用的全部参数被接受，无 unknown option
  - `--tools` 生效：init 事件显示 `Bash,Edit,Glob,Grep,Read,Write`
  - `permissionMode: default`、`slash_commands: []`、`mcp_servers: []`、`plugins: []`
  - `memory_paths` 落在 scratch 的 `claude-config` 下
  - 明文 HTTP 请求经过本地代理并被记录（`error: POST 127.0.0.1:<port> ([Errno 61] Connection refused)`）
  - 上游不可达时 CLI 重试 10 次，运行以 `timeout` 结束且部分输出完整保留
- 未验证：真实模型成功响应。当前网关账号返回 429（每周 / 每月上限），且没有搭假模型 API。

Increment 8 验证：

- 单元测试扩展到 138 个，结果为 `OK (skipped=9)`
- `artifact submit` 只接受当前阶段必需产物
- 产物已存在时拒绝覆盖
- 高风险阶段缺少人工审批时拒绝提交
- `content` 与 `content-file` 互斥
- `claude-code` 直接返回 artifacts 时 Stage Runner 拒绝执行

Increment 9 / v0.5.0 Alpha Sprint 验证：

- 集成后单元测试为 159 个，结果 `OK (skipped=13)`
- `verify_delivery.py` 为 21/21 通过
- 集成后的 fake model + Claude Code CLI 路径为 11/11 通过
- 集成后的 macOS 边界验证为 16/16 通过
- fake model 响应包含明确的 `Bash` tool call
- 未携带 dummy credential 时 API 返回 401
- 非 loopback bind 地址在 CLI 与 server 两层均被拒绝
- 请求记录不包含 prompt 或 credential
- 真实 Claude Code CLI 2.1.140 通过 `ANTHROPIC_BASE_URL` 调用本地 API
- `recon` 的两份必需产物均通过 artifact broker 提交
- Stage Runner 将项目状态推进到 `asset-mapping`
- 运行边界保持 `seatbelt/network-scoped`
- fake credential 在 evidence 中脱敏

- 单元测试扩展到 146 个，全部通过；`ruff check src tests` 通过
- `artifact submit` 返回 evidence ID，index 中 artifact hash / evidence hash / 实际文件 hash 三者一致
- evidence 绑定失败时产物回滚，且不留下 pending 临时文件
- 高风险 artifact 与对应 evidence record 均保留人工审批引用
- 报告生成 `artifact-trail.md`，final report 可追溯 artifact、evidence ID 和 hash
- 非法 artifact path、hash 不匹配、重复绑定均被拒绝

三次反思后的优化：

1. **Correctness**：绑定前重新读取 artifact 计算 hash 与大小，不信任调用方传入值；报告生成前逐条校验 evidence schema，避免畸形 index 进入交付物。
2. **Product value**：CLI 输出 evidence ID；报告增加 Artifact Trail、artifact 链接和审批引用，让“产物—证据—报告”形成可审查链路。
3. **Security / operational**：一次性 hard-link 创建防并发覆盖；index 原子替换降低半写入风险；同一 artifact path 禁止重复绑定；失败时按 hash 精确回滚。


已知限制：

- 边界依赖 macOS seatbelt；其他平台默认 fail closed
- 在已存在的沙箱内（如嵌套沙箱）seatbelt 无法再套一层，此时拒绝执行
- 去掉 `--bare` 后，CLI 会读取项目内 `CLAUDE.md` 与用户设置里的 hooks；动作仍被沙箱约束，但提示注入面变大
- host 名不解析成 IP，CIDR 只匹配 IP 字面量；需要按域名放行时必须显式列出
- fake model 只实现非流式 `/v1/messages` 响应，不代表真实模型质量，也不作为生产推理服务
- 读限制只覆盖常见凭据目录，不是完整文件系统白名单

当前增量验证（2026-12-15）：

```text
Ran 286 tests
OK
```

- `scripts/verify_asset_graph.py`：19/19 通过
- `scripts/verify_agent_boundary.py`：59 项检查，0 失败（含 4 个注入回归用例）
- `scripts/verify_delivery.py`：21/21 通过
- `scripts/verify_fake_model_e2e.py`：通过
- `ruff check`：本次改动文件全部通过

已知限制（本次增量）：

- 工具原始输出已有加框读取路径（`evidence show`），但 agent 仍可用 Read 直接打开 `evidence/` 下的文件；这一层目前是 prompt 约束，不是强制阻断
- 资产锚点已支持写入侧入口（`evidence add --asset-id` / `finding add --asset-id`），图内 append-only 锚点日志仍保留用于 `asset anchor`
- 资产观测日志只增不删，超大项目会持续增长

当前增量验证（2026-12-16）：

```text
Ran 302 tests
OK
```

- `scripts/verify_evidence_show.py`：9/9 通过
- `scripts/verify_asset_graph.py`：23/23 通过
- `scripts/verify_agent_boundary.py`：59 项检查，0 失败
- `scripts/verify_delivery.py`：21/21 通过
- `scripts/verify_fake_model_e2e.py`：通过
- `ruff check`：本次改动文件全部通过

## 14. 下一增量

v0.5.0-alpha 后的下一增量按 [ALPHA-SPRINT-PLAN](ALPHA-SPRINT-PLAN.md) 执行：

1. 用 fake model 验证多阶段连续推进，不只覆盖 `recon`。
2. 把 `verify_delivery.py` 纳入 release gate，并保持非零失败语义。
3. 评估 PyPI 发布与 GitHub Release 分发的后续节奏。
4. 进入 CyberGym 模块接入 finding registry、报告导出 PDF/DOCX、等保对象 / 控制项 / 证据映射。
