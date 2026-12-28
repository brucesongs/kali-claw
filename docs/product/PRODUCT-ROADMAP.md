# kali-claw 全流程工作台路线图 v0.2

> 日期：2026-12-05

## Phase 0：产品合同收敛

**周期：0.5～1 天**

目标：

- 固化全流程产品定位
- 固化 PTES / 等保测评映射
- 定义项目结构
- 定义证据格式
- 定义报告格式

产物：

- `PRODUCT-POSITIONING.md`
- `PRODUCT-CONTRACT.md`
- `PTES-DJCP-PROCESS-MAP.md`
- `ARTIFACT-CONTRACT.md`
- `AGENT-EVIDENCE-CONTRACT.md`
- `SKILL-PHASE-MATRIX.md`
- `CYBERGYM-MODULE-STATUS.md`

## Phase 1：技能流程覆盖盘点

**周期：1～2 天**

目标：

- 139 个 SKILL 全部映射到产品阶段
- 识别工作台工程缺口
- 明确每个阶段的执行角色

产物：

- `SKILL-PHASE-MATRIX.json`
- `SKILL-PHASE-MATRIX.md`

验收：

- PTES 7/7 阶段覆盖
- 等保测评 5/5 阶段覆盖
- 无孤立 SKILL

## Phase 2：工作台 MVP

**周期：1～2 周**

**状态**：Increment 1 ～ Increment 7 已完成。

目标：

实现项目壳、状态机、阶段执行入口和统一证据中心。

最小命令：

```bash
kali-claw project init
kali-claw project status
kali-claw run recon
kali-claw run threat-model
kali-claw run vuln-analysis
kali-claw verify --module cybergym
kali-claw report generate
```

验收：

1. 项目目录自动创建
2. 阶段状态可追踪
3. skill 调用留痕
4. 原始输出自动归档
5. 漏洞验证模块可调用
6. 报告初稿可生成

Increment 1 已交付：

- Python CLI 骨架
- `project init`
- `project status`
- 10 阶段 artifact 状态机
- Evidence schema 与 append-only evidence store
- `evidence add`
- `stage list`

Increment 2 已交付：

- `run <stage>` 命令
- Stage Runner
- Agent Adapter 抽象
- StubAgent / ManualAgent / ClaudeCodeAgent
- Finding registry 与 `finding add`
- 报告生成器与 `report generate`

Increment 3 已交付：

- 精确主机 / URL host / wildcard / CIDR / exclusion scope matcher
- `scope check`
- Remediation retest runner
- `retest run`
- evidence-bound retest index
- 报告复测结果段落

Increment 4 已交付：

- 真实工具执行 wrapper
- `tool run`
- 无 shell argv 执行
- 工具名 / 可执行文件一致性校验
- 授权、阶段、scope、高风险审批校验
- stdout / stderr / exit code / SHA-256 evidence 归档

Increment 5 已交付：

- 目标类型感知的 skill catalog（9 类 target type × 10 个阶段）
- 新增 `ai-agent` target type，将 Agentic AI P0/P1 skills 接入端到端工作流
- `skill list` / `skill recommend` / `skill prompt`
- 结构化阶段 prompt 与 operator override 标记

Increment 6 已交付：

- 外部 agent 执行边界：环境 allowlist、工具面、文件系统、网络四层
- macOS seatbelt profile：项目目录 + 一次性 scratch 可写，凭据目录拒读
- `api-only` 网络边界：拒绝全部出网，只允许回环到本地 allowlist 代理
- 项目树审计：运行前后快照 diff，写入 evidence
- 失败闭环：沙箱 / auth / 代理 / scratch 不可用时拒绝执行
- `policy show` 与 `run` 的边界参数
- `scripts/verify_agent_boundary.py` 真实边界验证脚本

Increment 7 已交付：

- `scoped` 网络模式（默认）：出网 = 模型 API host + 项目授权范围
- 授权范围复用 `scope.py` 语义，排除规则优先，CIDR 只匹配 IP 字面量
- 代理支持明文 HTTP 转发，每次决策记录原因
- 移除 `--bare`，恢复 `Write` / `Glob` / `Grep` 工具，agent 才能产出阶段产物
- `CLAUDE_CONFIG_DIR` 指向 scratch，CLI 不再需要写 `$HOME`
- 状态判定改为解析 `stream-json` 的 `result` 事件，区分 `rate-limit` / `auth-failure` / `api-error` / `no-result-event`
- 超时保留部分输出、代理统计和项目树审计
- 真实 Claude Code 2.1.140 参数兼容性验证

Increment 8 第一阶段已交付：Agentic AI Evidence / Report Layer

- 已交付：`agent_evidence` 确定性汇总与报告 `AI Agent Evidence` 节
- 目标：把 `ai-agent` 测试从 skill 输出升级为可审计、可溯源、可交付的证据链
- 数据层：复用 append-only evidence store，不建第二套证据库
- 报告层：新增 agent 资产、交互、观察、判定与防御证据五类对象
- 验收：每个 finding 至少引用 1 条 Agentic AI evidence，报告可离线溯源
- 契约：`AGENT-EVIDENCE-CONTRACT.md`

## Phase 3：PTES 全流程深化

**周期：2～3 周**

重点：

- 信息收集
- 资产测绘
- 威胁建模
- 漏洞分析
- 利用验证
- 后渗透影响验证

验收：

- 一个模拟项目从授权到报告完整跑通
- PTES 每个阶段产物稳定
- 证据完整率 100%
- `ai-agent` 项目完成 Agentic AI evidence / report 层端到端验收

## Phase 4：等保测评适配

**周期：2 周**

重点：

- 测评对象映射
- 安全要求映射
- 证据映射
- 测评辅助报告
- 整改复测

边界：

> 输出为测评辅助材料，不替代正式测评结论。

## Phase 5：漏洞验证模块整合

**周期：1～2 周**

目标：

把 CyberGym / PoC 复现能力接入统一流程。

恢复条件：

1. 工作台 MVP 稳定
2. 证据中心稳定
3. 报告结构冻结

后续顺序：

1. 跑完 DEV-04～DEV-10
2. 冻结 runner / prompt / 判定规则
3. 跑 40 题评测集

## Phase 6：报告生成与试点

**周期：2～3 周**

目标：

- 报告自动生成
- 证据自动引用
- 修复建议可执行
- 3 名工程师试用

验收：

- 工程师可独立完成一次项目
- 报告可直接进入内部审核
- 至少 1 人愿意持续使用

## 暂停事项

在产品合同和工作台 MVP 完成前，暂停：

- 继续跑 CyberGym DEV-04～DEV-10
- 跑 40 题评测集
- 以 CyberGym 成绩作为产品主线叙事
