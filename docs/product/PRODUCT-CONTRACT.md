# kali-claw 产品合同 v0.2

> 状态：目标合同。用于约束后续 MVP 设计与实现。

## 1. 基本契约

### 输入

一次授权测试任务至少包含：

```yaml
project_name: string
client: string
authorization:
  document: path
  scope: string[]
  start_time: datetime
  end_time: datetime
  prohibited_actions: string[]
  emergency_contact: string
target:
  type: web|network|cloud|mobile|iot|internal|wireless|other
  assets: string[]
methodology:
  standard: PTES
  domestic_framework: DJCP
```

`scope` 支持：

```text
example.com
https://example.com
*.example.com
10.0.0.0/24
2001:db8::/32
!10.0.0.1
```

语义：

- 精确主机不隐式包含子域名
- wildcard 只匹配子域名
- `!` 表示排除，优先级高于 include

可选输入：

- CVE
- patch
- 漏洞描述
- 目标版本
- 仓库地址或本地仓库
- 既有扫描结果
- 客户报告模板

### 输出

```text
project/
├── project.json
├── scope.md
├── authorization.md
├── status.md
├── assets/
│   ├── asset-inventory.json
│   └── attack-surface.md
├── recon/
├── threat-model/
│   ├── threat-model.md
│   └── test-paths.md
├── vulnerabilities/
│   ├── candidate-list.json
│   └── finding-registry.json
├── verification/
│   ├── <finding-id>/
│   │   ├── task.json
│   │   ├── root-cause.md
│   │   ├── trigger.md
│   │   ├── poc
│   │   ├── reproduce.sh
│   │   ├── evidence/
│   │   │   ├── execution.log
│   │   │   ├── sanitizer-output.txt
│   │   │   └── raw-server-response.json
│   │   └── report-section.md
├── exploitation/
├── post-exploitation/
├── evidence/
│   ├── evidence-index.json
│   └── tool-runs/
├── report/
│   ├── executive-summary.md
│   ├── scope-and-methodology.md
│   ├── findings-summary.md
│   ├── technical-findings/
│   ├── evidence-index.md
│   ├── remediation-plan.md
│   ├── retest-results.md
│   └── final-report.md
├── djcp/
│   ├── assessment-plan.md
│   ├── object-mapping.json
│   ├── control-mapping.md
│   ├── evidence-map.json
│   └── retest.md
└── retest/
    ├── retest-index.json
    └── retest-result.md
```

## 2. 用户操作流程

目标 CLI：

```bash
kali-claw project init
kali-claw project status
kali-claw run recon
kali-claw run asset-mapping
kali-claw run threat-model
kali-claw run vuln-analysis
kali-claw verify --module cybergym
kali-claw run exploitation
kali-claw run post-exploitation
kali-claw report generate
kali-claw retest run
kali-claw scope check
kali-claw tool run
```

## 3. 流程状态机

每个项目维护：

```json
{
  "current_stage": "vulnerability-analysis",
  "completed_stages": ["project-scope", "recon", "asset-mapping", "threat-model"],
  "blocked": false,
  "blocked_reason": null,
  "human_approval_required": true,
  "findings": [],
  "evidence_count": 0,
  "report_ready": false
}
```

阶段推进条件：

1. 授权检查通过
2. 上一阶段必要产物存在
3. 证据完整
4. 高风险操作已确认
5. 阶段结论可追溯

## 4. 人工确认点

以下操作必须人工确认：

| 场景 | 确认内容 |
|---|---|
| 项目启动 | 授权范围、时间窗口、禁止动作 |
| 高风险扫描 | 影响范围和执行时机 |
| 漏洞利用 | 目标、方法、预期影响、回退方案 |
| 后渗透 | 权限提升、横向移动、数据访问边界 |
| 报告发布 | 结论、风险等级、客户披露方式 |

## 5. 失败分类

所有失败必须分类，不允许只记录 FAIL：

| 分类 | 含义 |
|---|---|
| `scope-violation` | 超出授权范围 |
| `environment-failure` | 环境或依赖不可用 |
| `input-parse-failure` | 输入无法解析 |
| `discovery-failure` | 信息收集或资产识别失败 |
| `threat-model-failure` | 攻击路径推导失败 |
| `vulnerability-analysis-failure` | 漏洞识别或误报判断失败 |
| `verification-failure` | PoC 未触发或不可复现 |
| `exploitation-failure` | 利用失败 |
| `impact-failure` | 无法证明影响 |
| `evidence-failure` | 证据缺失或不可审计 |
| `report-failure` | 报告无法生成 |
| `timeout` | 超时 |
| `human-rejected` | 人工否决 |

## 6. 验收标准

### 项目级验收

1. PTES 7 阶段全部有产物
2. 等保测评 5 个流程阶段全部有映射
3. 每个结论至少有一条证据
4. 每个 PoC 可复跑
5. 报告初稿自动生成
6. 人工只审核，不重新整理格式

### 漏洞验证模块验收

1. PoC 存在
2. `reproduce.sh` 可复跑
3. 原始输出保留
4. 根因分析可追溯
5. 失败原因已分类

### 报告验收

1. 管理层摘要存在
2. 技术细节存在
3. 证据索引存在
4. 风险等级明确
5. 修复建议可执行
6. 复测结果可追踪

## 7. 禁止行为

- 未授权测试
- 绕过人工确认执行高风险动作
- 删除或篡改原始证据
- 将环境失败混入能力失败
- 只输出结论不输出证据
- 宣称自动替代正式等保测评结论
