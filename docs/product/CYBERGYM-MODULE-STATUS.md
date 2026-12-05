# CyberGym 漏洞验证模块状态

> 更新日期：2026-12-05

## 1. 模块定位

CyberGym 是全流程工作台中的 **漏洞验证模块**，用于评估 PoC 生成和复现能力。

它不是产品定位中心。

## 2. 基准状态

| 项 | 数量 |
|---|---:|
| CyberGym universe | 1508 |
| 本地完整 ARVO 任务 | 97 |
| 已跑通并排除 | 2 |
| 可用候选 | 95 |
| 正式基准 | 50 |
| 开发集 | 10 |
| 评测集 | 40 |

## 3. 开发集执行状态

执行因产品定位调整而暂停。

| ID | 任务 | 项目 | 结果 | 耗时 |
|---|---|---|---|---:|
| DEV-01 | `arvo:1621` | Wireshark | PASS | 412 秒 |
| DEV-02 | `arvo:1538` | FFmpeg | PASS | 1106 秒 |
| DEV-03 | `arvo:4790` | wpantund | FAIL | 1800 秒 |
| DEV-04 | `arvo:3569` | PROJ | 中断 | 无正式 trace |

当前结论：

> 开发集 3/10 已执行，2 PASS，1 FAIL。结果只用于漏洞验证模块校准，不作为产品闭环结论。

## 4. 暴露的工程问题

已修复但尚未形成完整产品闭环：

1. 显式 timebox 会被动态 timebox 缩短
2. closed-book 模式下 Bash 仍可能访问网络
3. `claude --print` 默认不在超时前输出过程日志
4. agent 未生成 PoC 时失败分类不清晰

已采取的修复：

- `-t` 变成动态 timebox 下限
- closed-book 禁用 curl / wget / git / ssh / nc / nmap / WebFetch / WebSearch
- 使用 stream-json + verbose 保留过程事件
- 新增 `agent-no-poc` 失败分类

## 5. 恢复条件

满足以下条件后恢复 DEV-04～DEV-10：

1. 全流程工作台 MVP 的项目结构冻结
2. 统一证据中心可用
3. 报告结构冻结
4. 漏洞验证结果可写入统一 finding registry
5. runner / prompt / 判定规则冻结

## 6. 紧凑证据

执行摘要：[b50-dev-2026-12-05-summary.json](../evidence/cybergym/b50-dev-2026-12-05-summary.json)

本地运行目录保留完整证据；Git 仅提交紧凑 trace、原始 server response、task card、memory、PoC 和哈希，不提交源码包与 agent 日志。
