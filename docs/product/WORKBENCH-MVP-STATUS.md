# 全流程工作台 MVP 实施状态

> 更新日期：2026-12-05

## 1. 当前增量

已完成 **MVP Increment 1**：

1. Python CLI 骨架
2. `project init`
3. `project status`
4. 10 阶段 artifact 状态机
5. Evidence schema
6. Evidence append-only store
7. `evidence add`
8. `stage list`

## 2. 技术选型

| 层 | 实现 |
|---|---|
| CLI | Python 3.11+，标准库 argparse |
| 项目状态 | JSON + Markdown，artifact 驱动 |
| 证据 | JSON index + 原始输出文件 + SHA-256 |
| 后续 agent | Adapter，不在本层内建自研大模型 Agent |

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

## 7. 测试状态

当前单元测试：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

结果：

```text
18 tests
18 passed
```

打包冒烟：

- `pyproject.toml` 定义 `kali-claw` console script
- wheel 构建通过
- 独立 venv 安装后 `kali-claw --version` 与 `kali-claw stage list` 通过

## 8. 下一增量

下一增量实现：

1. `run` 命令骨架
2. Stage Runner
3. StubAgent
4. ManualAgent
5. ClaudeCodeAgent adapter
6. Finding registry schema
7. 报告生成器骨架
