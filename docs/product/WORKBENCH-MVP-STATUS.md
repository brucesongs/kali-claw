# 全流程工作台 MVP 实施状态

> 更新日期：2026-12-09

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
2. 8 类 target type × 10 个阶段的确定性 skill catalog
3. `skill list`
4. `skill recommend`
5. `skill prompt`
6. 结构化阶段 prompt：Context / Objective / Required Artifacts / Evidence Contract / Safety Boundaries / Output Requirements
7. `run <stage>` 默认使用目标类型和阶段自动选择的 skill
8. 显式 `--skill` 保留 operator override，并标记为非 catalog 来源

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
| Scope | 精确主机 / URL host / wildcard / CIDR / exclusion |
| 复测 | evidence-bound retest index + finding 状态更新 |
| 工具执行 | subprocess argv + timeout + 原始输出哈希 |
| Skill 选择 | target type + stage 的确定性 catalog，支持 operator override |
| 阶段 prompt | 结构化模板，显式包含证据契约和安全边界 |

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

Agent Adapter：

| Adapter | 行为 |
|---|---|
| `manual` | 默认；生成人工任务卡，不执行工具 |
| `stub` | 生成显式标记的测试 artifact，用于流水线开发 |
| `claude-code` | 显式 opt-in；调用外部 Claude Code，不内建自研 Agent |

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

结果：

```text
69 tests
69 passed
```

打包冒烟：

- `pyproject.toml` 定义 `kali-claw` console script
- wheel 构建通过
- 独立 venv 安装后 `kali-claw --version` 与 `kali-claw stage list` 通过

端到端 Stub 冒烟：

- 按顺序执行 `recon` 到 `post-exploitation`
- 生成 7 条 stage evidence record
- 添加 1 条 evidence-bound finding
- 生成完整 draft report
- 执行 remediation retest
- 新增 1 条 `remediation-retest` evidence
- 重新生成包含复测结果的 draft report
- 项目状态推进到 `complete`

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
- 8 类 target type × 10 个阶段均有非空推荐
- `skill prompt` 生成结构化模板
- 越权 target 的 `skill prompt` 被拒绝
- Stage Runner 的 evidence record 记录自动选择的 skill

## 14. 下一增量

下一增量实现：

1. ClaudeCodeAgent 沙箱与网络边界
2. CyberGym 模块接入 finding registry
3. 报告导出 PDF/DOCX
4. 等保对象 / 控制项 / 证据映射
