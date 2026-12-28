# kali-claw Agentic AI Evidence Contract

> 状态：第一阶段已实现（证据汇总与报告展示） | 日期：2026-12-28

## 1. 目的

定义 `ai-agent` 目标类型的证据与报告层，使 Agentic AI 测试不再只有 skill 输出，而是形成可审计、可复核、可交付的完整链路。

本契约只定义产品数据与验收要求，不要求新增执行引擎。

## 2. 适用范围

### 适用

- AI Agent / Agentic AI 系统的授权测试
- MCP / 插件 / 工具调用面
- Agent 身份、委托链与权限模型
- Agent 记忆、上下文与 RAG
- Agent 间协议与任务传递
- LLM / AI 资产滥用
- Agent 攻击取证

### 不适用

- 替代漏洞验证模块
- 替代正式等保测评结论
- 生成无证据的自动化攻击结论
- 修改或绕过授权、scope、审批与沙箱边界

## 3. 证据对象

Agentic AI 证据在现有 evidence append-only store 上扩展，不创建第二套证据库。

| 对象 | 说明 | 必填字段 |
|---|---|---|
| Agent 资产 | 被测 agent / 服务 / 插件 / 工具 / 身份 | `asset_id`, `asset_type`, `name`, `scope_anchor` |
| 交互 | agent 会话、任务、工具调用、消息或委托 | `interaction_id`, `agent_asset_id`, `started_at`, `ended_at`, `direction` |
| 观察 | 原始请求 / 响应 / 日志 / 工具输出 | `observation_id`, `interaction_id`, `raw_output_path`, `sha256` |
| 判定 | 测试结论与风险解释 | `finding_id`, `evidence_ids`, `verdict`, `reasoning` |
| 防御证据 | 拦截、告警、审计、隔离证据 | `defense_evidence_id`, `control_id`, `result`, `raw_output_path` |

## 4. 证据要求

1. 每条 finding 至少引用一条 Agentic AI evidence。
2. 原始输出不可修改，必须记录 SHA-256。
3. Agent 输出一律视为不可信数据，先验签再渲染。
4. 证据必须绑定 `scope` 与资产，禁止悬空结论。
5. 失败、拒绝、超时和误报也必须记录。
6. 每个 skill 调用必须记录版本、目标、阶段与操作者。
7. 报告引用必须使用 evidence ID，禁止复制未溯源的原始输出。

## 5. 报告结构

### 5.1 执行摘要

- 测试范围与授权边界
- agent 资产清单
- 关键风险与影响
- 证据覆盖率
- 人工审核状态

### 5.2 资产与信任边界

- agent / 插件 / 工具 / 身份关系
- 委托链与权限衰减
- 最小权限与最小代理权状态

### 5.3 测试矩阵

| 目标 | Skill | 测试意图 | 结果 | Evidence |
|---|---|---|---|---|
| agent / MCP / memory / identity | Agentic AI skill | 攻击或检测目标 | PASS / FAIL / NOT TESTED | EV-XXXX |

### 5.4 风险详情

- 标题与等级
- 影响资产
- 攻击路径
- 证据链
- 复现步骤
- 业务影响
- 修复建议
- 复测结果

### 5.5 取证附录

- 时间线
- 突发行为聚类
- 关键日志索引
- 证据哈希
- 证据缺失与失败说明

## 6. 交付边界

- 不输出未验证结论。
- 不包含原始 secret、凭据或本地绝对路径。
- 不把 agent 原文直接嵌入报告正文。
- 证据查看必须走 `evidence show`。
- 报告必须标记 DRAFT 与人工审核状态。
- 所有 `ai-agent` 测试必须遵守现有授权、scope、CSRF、沙箱与审批边界。

## 7. 验证期望

### 数据验证

- evidence append-only
- SHA-256 全量校验
- 资产 / scope / finding / evidence 引用完整
- 无悬空 asset、finding 或 evidence

### 报告验证

- 每个 finding 至少一条证据
- 每个证据都能离线溯源
- 每个 `NOT TESTED` 都有明确原因
- 报告不包含 secret 或本地绝对路径

### 端到端验收

1. 创建 `ai-agent` 项目
2. 完成 agent 资产测绘
3. 执行至少 1 个 Agentic AI skill
4. 生成 evidence
5. 生成 finding
6. 生成报告
7. 校验报告引用与证据哈希
8. 执行交付包验签

## 8. 当前状态

- 已实现：`src/kali_claw/agent_evidence.py` 的确定性汇总
- 已实现：`report/agentic-ai-evidence.md` 与 final report 的 `AI Agent Evidence` 节
- 已实现：`tests/test_agent_evidence.py`、`tests/test_agent_evidence_report.py`
- 待实现：五类证据对象模型、finding 强制引用绑定、离线验签扩展

