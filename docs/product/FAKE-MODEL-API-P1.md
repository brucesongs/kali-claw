# v0.5.0-alpha Task P1：本地 fake model API 与真实 CLI 端到端

> 状态：本任务包已完成。该能力仅用于本地集成测试，不用于生产推理。

## 1. 目标

P1 要解决的问题是：在不需要消耗线上模型额度、不依赖外部服务可用性的前提下，验证 Claude Code CLI、外部 agent 边界、artifact broker 和 Stage Runner 能否真正串成一条闭环。

## 2. 实现

1. 新增 `src/kali_claw/fake_model.py`：
   - 提供 `FakeModelServer`，只绑定 loopback 地址。
   - 实现 `POST /v1/messages` 和 `GET /healthz`。
   - 校验 `x-api-key` 或 `Authorization: Bearer`，拒绝未授权请求。
   - 限制请求体大小，只记录脱敏后的请求元数据，不记录 prompt 或凭据。
   - 从阶段 prompt 解析 stage，按 `STAGE_REQUIREMENTS` 依次返回 `Bash` tool call。
   - tool call 只调用 `<cli-prefix> artifact submit`，不直接写文件。
2. 新增 CLI：
   - `kali-claw fake-model serve`
   - 支持 `--host`、`--port`、`--api-key`、`--cli-command`、`--model-name`。
   - CLI 和 server 双层拒绝非 loopback bind 地址。
3. 新增端到端验证：
   - `scripts/verify_fake_model_e2e.py`
   - 启动本地 fake model API。
   - 初始化授权测试项目。
   - 通过 `ANTHROPIC_BASE_URL` 调用真实 Claude Code CLI。
   - 在 seatbelt + scoped network 边界内执行 `recon`。
   - 验证两份必需产物均通过 artifact broker 提交。
   - 验证项目状态从 `recon` 推进到 `asset-mapping`。
4. 修正外部 agent 临时目录：
   - `child_environment` 现在同时设置 `CLAUDE_CODE_TMPDIR`、`CLAUDE_TMPDIR` 和 `BUN_TMPDIR`。
   - 避免 Claude Code Bash 工具在 scratch 之外创建 shell snapshot。

## 3. 三次反思与优化

### 反思 1：correctness

初始端到端验证发现 Claude Code Bash 工具尝试在系统临时目录下创建 shell snapshot，seatbelt 拒绝后导致 artifact 提交失败。这个失败不是模型 API 或 artifact broker 的逻辑错误，而是 Claude Code 的运行时临时目录与环境边界没有对齐。

优化：

- 将 Claude Code 和 Bun 的专用临时目录全部指向 kali-claw 的一次性 scratch 目录。
- 端到端断言从“固定请求次数”改为“按 tool_result 轮次分组”，容忍 Claude Code 2.1.140 对同一轮次发起的重复 API 请求。
- 产物提交断言改为检查两个具体 destination，避免把重复 stdout 计为失败。

### 反思 2：product value

仅提供一个库函数不足以支撑日常验证。P1 的产品价值在于一条可复现、可启动、可失败的验证路径。

优化：

- 增加 `kali-claw fake-model serve`，使本地 API 可直接启动。
- 增加真实 CLI 端到端脚本，验证的不只是 HTTP 响应，还包括边界、工具调用、产物提交和状态推进。
- 缺少 Claude Code CLI 或 seatbelt 时返回 `SKIP`/退出码 2，不伪造通过。

### 反思 3：security / operational

fake model API 虽然是测试组件，但会接收 Claude Code 请求和测试凭据，不能放宽安全边界。

优化：

- 只允许 loopback bind。
- 必须携带 dummy credential，缺失或错误返回 401。
- 请求体超过 4 MiB 返回 413。
- 记录中不保存 prompt、headers 或 credential。
- 高风险阶段只有在阶段 prompt 携带真实 approval reference 时才把 `--human-approval` 传给 artifact broker。
- 端到端仍使用 `seatbelt/network-scoped`、环境 allowlist、egress proxy 和 artifact broker，不为了测试绕过边界。
- fake credential 在 evidence 中脱敏。
- CLI 启动后等待后台 server 线程退出，避免同一 HTTP server 被两个线程同时 serve。

## 4. 验证结果

单元测试：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

真实 CLI 端到端：

```bash
PYTHONPATH=src python3 scripts/verify_fake_model_e2e.py
```

已验证：

- Claude Code CLI 2.1.140 通过 `ANTHROPIC_BASE_URL` 调用本地 fake model API。
- fake model 返回明确的 `Bash` tool call。
- Agent 通过 `artifact submit` 提交 `recon/recon-report.md` 和 `assets/asset-inventory.json`。
- Stage Runner 将项目状态推进到 `asset-mapping`。
- 外部 agent 没有直接返回 artifacts。
- 运行边界为 `seatbelt/network-scoped`。
- 测试凭据未出现在 evidence 原始输出中。

## 5. 局限

1. fake model 只实现 `/v1/messages` 的非流式 JSON 响应；未实现完整 Anthropic SSE 协议。
2. 端到端结果依赖 Claude Code 2.1.140 的实际行为；CLI 行为变化时需要复验。
3. 该 API 只生成确定性测试产物，不代表模型推理质量，也不产生安全结论。
4. 端到端需要本机存在 Claude Code CLI 和 macOS seatbelt；不可用时返回退出码 2，不能作为通过依据。

## 6. 下一步

1. 为 fake model 增加可选 SSE 响应，降低对 CLI 非流式兼容行为的依赖。
2. 将真实 CLI 端到端标记为独立 integration 测试层，与单元测试分层执行。
3. 在 P2 中用同一 fake model 验证 `asset-mapping` 到 `vuln-analysis` 的多阶段连续推进。
