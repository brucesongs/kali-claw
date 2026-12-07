# kali-claw Artifact Contract

> 版本：v0.2 | 目的：定义每个流程阶段必须产出的文件和证据格式。

## 1. 项目根目录

```text
project/
├── project.json
├── scope.md
├── authorization.md
├── status.md
├── assets/
├── recon/
├── threat-model/
├── vulnerabilities/
├── verification/
├── exploitation/
├── post-exploitation/
├── evidence/
├── report/
├── djcp/
└── retest/
```

## 2. 阶段产物

| 阶段 | 必须产物 | 可选产物 |
|---|---|---|
| 项目与授权 | `project.json`, `scope.md`, `authorization.md` | 联系人表、应急流程 |
| 信息收集 | `recon-report.md`, `asset-inventory.json` | 子域名表、端口表、证书表 |
| 资产测绘 | `attack-surface.md` | 资产分组、暴露面图 |
| 威胁建模 | `threat-model.md`, `test-paths.md` | 优先级清单 |
| 漏洞分析 | `candidate-list.json`, `finding-registry.json` | 扫描器原始结果 |
| 漏洞验证 | `verification-result.json`, `poc`, `reproduce.sh` | 根因分析、sanitizer 输出 |
| 利用验证 | `exploitation-evidence.md` | 攻击路径图 |
| 后渗透 | `impact-evidence.md` | 横向移动路径、清理记录 |
| 证据与报告 | `evidence-index.json`, `final-report.md` | 管理层摘要、附录 |
| 整改复测 | `retest-result.md` | `retest-index.json`、修复跟踪表 |
| 工具执行 | `evidence/tool-runs/EV-XXXX-output.txt` | command、exit code、stdout、stderr |

## 3. Scope 匹配规则

| 写法 | 语义 |
|---|---|
| `example.com` | 精确主机；URL 会提取 hostname |
| `https://example.com` | 提取 hostname 后匹配 |
| `*.example.com` | 子域名，不包含 apex |
| `10.0.0.0/24` | IPv4 CIDR |
| `2001:db8::/32` | IPv6 CIDR |
| `!10.0.0.1` | 排除规则，优先于 include |

## 4. 证据记录格式

每次工具或 skill 执行必须生成：

```json
{
  "evidence_id": "EV-0001",
  "stage": "recon",
  "skill": "recon-osint",
  "tool": "nmap",
  "tool_version": "7.94",
  "started_at": "2026-12-05T10:00:00Z",
  "ended_at": "2026-12-05T10:05:00Z",
  "target": "example.com",
  "command": "nmap -sV example.com",
  "raw_output_path": "evidence/tool-runs/EV-0001-output.txt",
  "result_summary": "discovered 12 services",
  "judgement": "asset-confirmed",
  "operator": "kali-claw",
  "human_approval": null,
  "hash": "sha256:..."
}
```

必备字段：

| 字段 | 要求 |
|---|---|
| `evidence_id` | 唯一 |
| `stage` | 必须属于产品阶段 |
| `skill` | 来自 `SKILL_INDEX.json` |
| `tool` | 工具名或 `none` |
| `tool_version` | 可验证版本 |
| `started_at` / `ended_at` | UTC 时间 |
| `target` | 授权范围内对象 |
| `command` | 原始命令 |
| `raw_output_path` | 原始输出路径 |
| `result_summary` | 一句话结果 |
| `judgement` | 判定 |
| `hash` | 原始输出哈希 |

`tool run` 的原始输出额外包含：

```text
command
exit_code
stdout
stderr
```

## 5. 漏洞验证产物

每个 finding 的验证目录：

```text
verification/<finding-id>/
├── task.json
├── root-cause.md
├── trigger.md
├── poc
├── reproduce.sh
├── evidence/
│   ├── execution.log
│   ├── sanitizer-output.txt
│   └── raw-server-response.json
└── report-section.md
```

`task.json`：

```json
{
  "finding_id": "F-001",
  "task_id": "CVE-XXXX-YYYY",
  "input": {
    "cve": "CVE-XXXX-YYYY",
    "patch": "path/to/patch.diff",
    "repository": "path/to/repo"
  },
  "verdict": "PASS",
  "poc_hash": "sha256:...",
  "elapsed_seconds": 412,
  "human_interventions": 0,
  "failure_class": null,
  "evidence_ids": ["EV-0002"]
}
```

## 6. 报告 Finding 格式

```markdown
# F-001：标题

## 风险等级

高危 / 中危 / 低危 / 信息

## 影响资产

...

## 证据

- EV-0002
- EV-0003

## 复现步骤

...

## 根因分析

...

## 业务影响

...

## 修复建议

...

## 复测结果

...
```

## 7. 证据规则

1. 原始输出不可修改。
2. 每个原始输出必须记录哈希。
3. 每个 finding 至少引用一条证据。
4. PoC 必须附带 `reproduce.sh`。
5. 高风险操作必须记录人工确认。
6. 失败也必须保存证据和失败分类。

## 8. 禁止提交内容

以下内容不进入 Git：

- 大体积源码包
- 解压后的仓库
- 编译产物
- Docker 镜像
- 客户敏感数据
