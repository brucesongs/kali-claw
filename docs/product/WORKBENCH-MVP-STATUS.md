# 全流程工作台 MVP 实施状态

> 更新日期：2026-12-06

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

## 2. 技术选型

| 层 | 实现 |
|---|---|
| CLI | Python 3.11+，标准库 argparse |
| 项目状态 | JSON + Markdown，artifact 驱动 |
| 证据 | JSON index + 原始输出文件 + SHA-256 |
| 后续 agent | Adapter，不在本层内建自研大模型 Agent |
| Agent 执行 | 可插拔 Adapter：manual / stub / claude-code |
| Finding | JSON registry + evidence ID 强绑定 |
| 报告 | Markdown 多文件 + final-report |

## 3. 当前命令

开发模式：

```bash
PYTHONPATH=src python3 -m kali_claw --help
```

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

Agent Adapter：

| Adapter | 行为 |
|---|---|
| `manual` | 默认；生成人工任务卡，不执行工具 |
| `stub` | 生成显式标记的测试 artifact，用于流水线开发 |
| `claude-code` | 显式 opt-in；调用外部 Claude Code，不内建自研 Agent |

## 8. Finding 规则

1. finding 必须绑定至少一个已存在的 evidence ID。
2. asset 必须在授权 scope 内。
3. risk 只允许 `high` / `medium` / `low` / `info`。
4. status 只允许 `candidate` / `verified` / `false-positive` / `remediated` / `rejected`。
5. registry 同时维护 `finding-registry.json` 和 `candidate-list.json`。

## 9. 报告规则

`report generate` 只在当前阶段为 `evidence-reporting` 时允许执行。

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
└── final-report.md
```

报告明确标记：

- DRAFT
- 需要人工审核
- 未发现不等于无风险
- DJCP 输出不替代正式测评结论

## 10. 测试状态

当前单元测试：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

结果：

```text
32 tests
32 passed
```

打包冒烟：

- `pyproject.toml` 定义 `kali-claw` console script
- wheel 构建通过
- 独立 venv 安装后 `kali-claw --version` 与 `kali-claw stage list` 通过

端到端 Stub 冒烟：

- 按顺序执行 `recon` 到 `post-exploitation`
- 生成 7 条 evidence record
- 添加 1 条 evidence-bound finding
- 生成完整 draft report
- 项目状态推进到 `remediation-retest`

## 11. 下一增量

下一增量实现：

1. Skill 自动选择与 stage-specific prompt 模板
2. 真实工具执行 wrapper
3. ClaudeCodeAgent 沙箱与网络边界
4. CyberGym 模块接入 finding registry
5. 复测 runner
6. 报告导出 PDF/DOCX
