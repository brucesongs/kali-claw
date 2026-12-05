# PTES 与等级保护测评流程映射

> 版本：v0.2 | 日期：2026-12-05

## 1. 标准关系

| 标准 | 在 kali-claw 中的角色 |
|---|---|
| PTES | 技术渗透测试执行流程 |
| 等级保护测评 | 国内评估流程、测评对象、证据组织和报告结构 |

两者不是替代关系：

- PTES 回答“如何执行深度技术测试”。
- 等级保护测评回答“如何组织国内评估流程和证据”。

## 2. 总体映射

| PTES | 等保测评流程 | kali-claw 产品阶段 | 必要产物 |
|---|---|---|---|
| Pre-engagement Interactions | 测评准备 | 项目与授权 | `scope.md`, `authorization.md` |
| Intelligence Gathering | 现场测评 / 信息采集 | 信息收集 | `recon-report.md`, `asset-inventory.json` |
| Intelligence Gathering | 现场测评 / 对象确认 | 资产测绘 | `attack-surface.md` |
| Threat Modeling | 方案编制 | 威胁建模 | `threat-model.md`, `test-paths.md` |
| Vulnerability Analysis | 现场测评 | 漏洞分析 | `candidate-list.json` |
| Vulnerability Analysis | 现场测评 | 漏洞验证 | `verification-result.json` |
| Exploitation | 现场测评 / 技术验证 | 利用验证 | `exploitation-evidence.md` |
| Post Exploitation | 风险影响分析 | 后渗透影响验证 | `impact-evidence.md` |
| Reporting | 分析与报告编制 | 证据与报告 | `final-report.md`, `evidence-index.md` |
| Reporting | 整改复测 | 整改与复测 | `retest-result.md` |

## 3. PTES 阶段定义

### 3.1 Pre-engagement Interactions

目标：

- 确认授权
- 明确范围
- 定义时间窗口
- 约定禁止动作
- 建立应急联系人

kali-claw 产物：

```text
project.json
scope.md
authorization.md
```

### 3.2 Intelligence Gathering

目标：

- 收集目标信息
- 发现资产
- 识别暴露面
- 建立攻击面初图

kali-claw 产物：

```text
asset-inventory.json
attack-surface.md
tool-runs/
```

### 3.3 Threat Modeling

目标：

- 识别高价值资产
- 推导攻击路径
- 确定测试优先级
- 关联技术栈风险

kali-claw 产物：

```text
threat-model.md
test-paths.md
priority-list.json
```

### 3.4 Vulnerability Analysis

目标：

- 归一化扫描结果
- 关联 CVE
- 判断误报
- 评估可利用性
- 执行漏洞验证

kali-claw 产物：

```text
candidate-list.json
finding-registry.json
verification/
```

### 3.5 Exploitation

目标：

- 在授权范围内验证漏洞可利用性
- 证明攻击条件
- 记录操作证据

kali-claw 产物：

```text
exploitation-evidence.md
attack-path.json
```

### 3.6 Post Exploitation

目标：

- 验证权限提升
- 验证横向移动
- 证明敏感数据访问或业务影响
- 记录清理动作

kali-claw 产物：

```text
impact-evidence.md
lateral-movement-path.md
cleanup-record.md
```

### 3.7 Reporting

目标：

- 汇总发现
- 引用证据
- 给出风险等级
- 提供修复建议
- 跟踪复测

kali-claw 产物：

```text
executive-summary.md
technical-findings/
evidence-index.md
remediation-plan.md
retest-result.md
```

## 4. 等级保护测评流程映射

### 4.1 测评准备

对应：

- 项目初始化
- 授权确认
- 范围登记
- 测评对象初识

### 4.2 方案编制

对应：

- 测试计划
- 对象选择
- 威胁模型
- 测试路径
- 工具与用例

### 4.3 现场测评

对应：

- 信息收集
- 资产测绘
- 漏洞分析
- 漏洞验证
- 利用验证
- 影响验证

### 4.4 分析与报告编制

对应：

- 发现归并
- 风险分析
- 证据索引
- 报告生成

### 4.5 整改复测

对应：

- 修复建议
- 整改跟踪
- 回归验证
- 复测报告

## 5. 等保测评辅助边界

kali-claw 可以输出：

- 测评对象映射
- 技术验证证据
- 安全控制验证结果
- 证据索引
- 测评辅助报告

kali-claw 不输出：

- 正式等级保护测评结论
- 替代测评机构的法定意见

## 6. CyberGym 模块位置

CyberGym 只服务以下链路：

```text
Vulnerability Analysis
  -> Vulnerability Verification Module
       -> PoC
       -> Evidence
       -> Report Section
```

它不参与：

- 项目授权
- 资产测绘
- 威胁建模
- 报告总框架
- 等保测评结论
