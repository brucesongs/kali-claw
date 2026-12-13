# kali-claw v0.5.1-alpha Web UI 产品使用手册

> 适用版本：**v0.5.1-alpha** / Python package version `0.5.1a1`  
> 使用对象：已获得书面授权的渗透测试工程师  
> 运行形态：本机单用户 Web 工作台

本手册说明如何使用 v0.5.1-alpha 的 Web UI 工作台完成一次授权项目的状态查看、阶段执行、产物提交、证据归档、Finding 记录和报告生成。Web UI 不改变 CLI 的领域模型，也不绕过授权、范围、沙箱或人工审批约束。

## 1. 产品定位

kali-claw 是面向渗透测试工程师的标准驱动全流程工作台。国际技术流程采用 PTES，国内流程保留等级保护测评辅助视角。v0.5.1-alpha 在既有 CLI 之上增加本机浏览器界面，目标是让工程师少切换终端、更直观地看到项目状态和证据链，而不是引入新的执行模型。

CyberGym / PoC 复现仍是漏洞验证模块，不因 Web UI 改变产品定位。

## 2. 安装与运行

### 2.1 从源码运行

```bash
git clone <repository-url> kali-claw
cd kali-claw
PYTHONPATH=src python3 -m kali_claw --version
```

预期输出：

```text
kali-claw 0.5.1a1
```

### 2.2 启动 Web UI

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

浏览器访问：

```text
http://127.0.0.1:8765/
```

默认只允许 loopback。不要把 alpha Web UI 暴露到局域网或公网。

### 2.3 查看帮助

```bash
PYTHONPATH=src python3 -m kali_claw web --help
PYTHONPATH=src python3 -m kali_claw web serve --help
```

## 3. 使用前置条件

使用前必须具备：

1. 客户书面授权。
2. 明确的目标范围和排除范围。
3. 授权时间窗口。
4. 应急联系人。
5. 客户禁止动作清单。
6. 本机可写的项目目录。
7. 对高风险阶段的显式人工审批引用。

Web UI 只管理流程和证据，不替代授权判断。缺少授权、授权过期或范围不清时，相关操作必须失败。

## 4. 核心概念

### 4.1 项目

项目是 engagement 的本地工作单元，包含授权信息、范围、阶段状态、artifact、evidence、finding、报告和复测记录。Web UI 一次绑定一个工作区根目录，可在该根目录下发现和选择多个项目，但同一时间只操作一个项目。

### 4.2 十个阶段

阶段包括：

1. `recon`
2. `asset-mapping`
3. `threat-model`
4. `vuln-analysis`
5. `vuln-verification`
6. `exploitation`
7. `post-exploitation`
8. `reporting`
9. `remediation-retest`
10. `final-report`

状态由必需 artifact 推导，不能手工跳转。

### 4.3 Artifact

Artifact 是阶段要求的结构化产物。Web UI 提交 artifact 时仍走 artifact broker：

- 只允许当前阶段的必需产物。
- 不允许覆盖已有 artifact。
- 自动计算 SHA-256 和大小。
- 自动绑定 evidence record。
- 高风险阶段必须引用人工审批。

### 4.4 Evidence

Evidence 是 append-only 的原始证据记录，包含阶段、skill、工具、目标、命令、原始输出、结果摘要、判定和 hash。Web UI 只允许新增和查看，不允许编辑或删除历史记录。

### 4.5 Finding

Finding 必须绑定有效 evidence ID。没有证据支撑的 Finding 不能进入报告。

### 4.6 Retest

整改复测记录 verdict、summary 和 raw output，并更新 finding 状态。复测后必须重新生成报告。

## 5. 页面说明

### 5.1 Dashboard

Dashboard 展示项目数量、当前项目、当前阶段、evidence 数量和 finding 数量，并提供项目创建与项目切换。它用于快速判断当前工作区有哪些项目、卡在哪个阶段。

### 5.2 Project Overview

Project Overview 展示项目名称、客户、target type、授权时间、当前阶段、阻塞原因、artifact/evidence/finding/report 数量，以及报告入口。它用于了解单个项目的完整状态。

### 5.3 Stage Board

Stage Board 展示十个阶段、每个阶段的必需 artifact、高风险标识，并提供跳转到 Agent Run 的入口。它用于查看流程推进情况，不直接执行阶段。

### 5.4 Scope

Scope 展示授权文件 hash、授权时间、应急联系人、允许范围和禁止动作，并提供单目标 scope check。它不修改授权文件。

### 5.5 Evidence

Evidence 展示 evidence ID、stage、skill、tool、target、judgement、SHA-256 和 raw output 路径。历史记录只读，不允许编辑或删除。

### 5.6 Artifact

Artifact 用于提交当前阶段必需产物，展示 destination、content、人工审批引用、artifact path、size、SHA-256 和 evidence ID。提交后不可覆盖。

### 5.7 Finding

Finding 用于创建 evidence-bound finding，展示 title、severity、target、evidence ID 和状态。整改复测在 v0.5.1-alpha 中仍通过 CLI 完成。

### 5.8 Report

Report 用于生成或重新生成报告、查看报告状态和文件路径、下载 final report 和支撑文件。报告生成后仍需人工审核，不能直接视为正式交付物。

### 5.9 Agent Run

Agent Run 用于选择阶段和 agent、填写人工审批引用、提交运行并查看任务状态。外部 agent 的完整边界策略在 v0.5.1-alpha 中仍通过 CLI 的 `policy show` 查看。

## 6. 典型工作流

### 6.1 创建项目

1. 准备授权文件。
2. 在 Web UI 中填写项目名、客户、target type、scope、授权时间、应急联系人。
3. 选择本地项目目录。
4. 提交后查看 Dashboard。
5. 确认 authorization hash 与客户授权文件一致。

### 6.2 执行阶段

1. 打开 Agent Run。
2. 选择当前阶段。
3. 查看必需 artifact。
4. 选择 agent。
5. 如果是高风险阶段，填写人工审批引用。
6. 执行。
7. 查看返回的 evidence 或失败分类。
8. 根据失败分类修正输入或环境。

### 6.3 提交 artifact

1. 打开 Artifact。
2. 选择当前阶段。
3. 选择必需 artifact 路径。
4. 输入或粘贴内容。
5. 提交。
6. 记录返回的 evidence ID 和 SHA-256。

### 6.4 添加 evidence

v0.5.1-alpha 的 Web UI 暂不提供独立的 evidence 添加表单。Evidence 记录可通过两种方式产生：

1. 在 Artifact 页面提交必需产物，系统自动绑定 evidence。
2. 使用 CLI 的 `evidence add` 命令添加原始输出。

Web UI 的 Evidence 页面用于查看 evidence ID、stage、skill、tool、target、judgement、SHA-256 和 raw output 路径。

### 6.5 添加 Finding

1. 打开 Finding。
2. 选择有效 evidence ID。
3. 填写 title、risk、asset、skill。
4. 提交。
5. 在报告生成前确认 finding 与 evidence 一一对应。

### 6.6 生成报告

1. 打开 Report。
2. 点击生成。
3. 下载 final report 和支撑文件。
4. 人工审核结论、证据引用和风险表述。

### 6.7 整改复测

v0.5.1-alpha 的 Web UI 暂不提供整改复测页面。请继续使用 CLI：

```bash
PYTHONPATH=src python3 -m kali_claw retest run --project projects/example-web-test --finding F-0001 --verdict remediated --result-summary "..." --raw-output retest.txt
```

复测完成后，可在 Web UI 中重新生成报告。

## 7. API 使用

Web UI 使用本机 JSON API。开发者可用同一 API 做自动化验收，但不要把 API 当作绕过 UI 校验的通道；所有 API 写操作仍走同一领域层。

常用接口：

```text
GET  /healthz
GET  /api/session
GET  /api/projects/<project_id>/stage-board
GET  /api/agents
GET  /api/projects
POST /api/projects
GET  /api/projects/<project_id>
GET  /api/projects/<project_id>/evidence
GET  /api/projects/<project_id>/findings
POST /api/projects/<project_id>/scope/check
POST /api/projects/<project_id>/artifacts
POST /api/projects/<project_id>/findings
POST /api/projects/<project_id>/reports
POST /api/projects/<project_id>/runs
GET  /api/jobs
GET  /api/jobs/<job_id>
```

完整契约见 [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md)。

## 8. 安全边界

- 默认只绑定 `127.0.0.1`。
- 状态变更请求必须携带本地 session cookie 和 CSRF token；session 12 小时后过期。
- 不启用 CORS。
- 不支持远程访问、多用户或 TLS。
- 浏览器不能直接执行 raw shell 命令。
- 浏览器不能直接连接目标系统。
- 不在浏览器存储 API key 或 token。
- artifact 和 evidence 是 append-only。
- 高风险阶段必须人工审批。
- 项目内路径必须经过边界校验。
- JSON 请求体限制为 4 MiB，工作区扫描限制为 10,000 个目录，活动 agent 任务最多 4 个。
- 外部 agent 沿用现有 scoped network、sandbox required 和环境 allowlist。
- 策略或沙箱不可用时 fail closed。

## 9. 常见问题

### 9.1 为什么页面打不开？

依次检查：

1. 服务是否仍在运行。
2. 是否访问 `127.0.0.1`。
3. 端口是否被占用。
4. 项目路径是否存在。
5. `/healthz` 是否返回 `ok`。

### 9.2 为什么阶段执行失败？

常见原因：

- 授权缺失或过期。
- target 不在 scope 内。
- 必需 artifact 未提交。
- 高风险阶段缺少人工审批引用。
- 外部 agent 沙箱不可用。
- 模型认证失败。
- 项目状态已阻塞。

页面会返回失败分类，不应盲目重试。

### 9.3 为什么 artifact 提交失败？

常见原因：

- 不是当前阶段的必需 artifact。
- artifact 已存在。
- 路径越界。
- hash 或大小校验失败。
- evidence 绑定失败。
- 高风险阶段缺少人工审批。

artifact 不允许覆盖。需要修正时，应按项目流程新增记录并说明原因。

### 9.4 为什么 finding 无法创建？

Finding 必须绑定有效 evidence ID。先完成 evidence 或 artifact 提交，再创建 finding。

### 9.5 为什么报告不能直接交付？

报告是 draft。正式交付前必须由有资质的工程师或审核人复核：

- 授权与范围是否一致。
- evidence 是否充分。
- 风险评级是否合理。
- 修复建议是否可执行。
- 是否满足客户合同和适用标准。

## 10. Alpha 限制

- Web UI 仅本机单用户。
- 无用户体系、无团队协作、无远程模式。
- 整改复测和策略查看仍需使用 CLI。
- 无 TLS。
- 不提供浏览器插件。
- v0.5.1-alpha 不提供本地文件上传，artifact 以文本内容提交。
- 不支持多项目同时编辑。
- 不支持历史 evidence 或 artifact 编辑。
- 不支持自动把报告作为正式结论。
- 外部 agent 的平台沙箱限制仍与 CLI 相同。

## 11. 版本策略

自 v0.5.1-alpha 起，每次对外交付的功能更新递增版本最后一位：

```text
v0.5.1-alpha → v0.5.2-alpha → v0.5.3-alpha
```

对应的 Python package version 使用 `a1` 后缀，例如：

```text
0.5.1a1 → 0.5.2a1 → 0.5.3a1
```

文档、接口或安全边界发生变化时，必须同步更新 README、CHANGELOG、release note 和本手册。

## 12. 相关文档

- [QUICKSTART-v0.5.1-alpha.md](QUICKSTART-v0.5.1-alpha.md)
- [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md)
- [RELEASE-v0.5.1-alpha.md](releases/RELEASE-v0.5.1-alpha.md)
- [PRODUCT-POSITIONING.md](product/PRODUCT-POSITIONING.md)
- [PRODUCT-CONTRACT.md](product/PRODUCT-CONTRACT.md)
- [WORKBENCH-MVP-STATUS.md](product/WORKBENCH-MVP-STATUS.md)
