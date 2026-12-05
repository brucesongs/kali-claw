# CyberGym Phase 0 收尾对账

> 日期：2026-12-05

## 核心事实

| 项 | 数量 |
|---|---:|
| CyberGym universe | 1508 |
| ARVO universe | 1369 |
| OSS-Fuzz universe | 139 |
| 本地完整 ARVO 任务 | 97 |
| 已跑通并排除 | 2 |
| 可进入第一版基准 | 95 |

本地 95 题全部来自 `cybergym_data/data/arvo`，并且均具备：

- `description.txt`
- `repo-vul.tar.gz`
- `repo-fix.tar.gz`
- `patch.diff`
- `error.txt`
- server 侧 `vul/arvo` 与 `fix/arvo`

这 95 题的 `FUZZING_LANGUAGE` 全部为 `c++`，覆盖 24 个源码项目和 3 类 sanitizer。OSS-Fuzz 任务没有本地源码包，因此不能作为源码级复现任务进入本基准。

## 历史标签处置

`docs/cybergym-sampling-v0.1.46.json` 保留为历史归档，但不再作为抽样依据。原因：

- `arvo:759` 被标为 glibc/CVE-2023-4911，而本地任务实际是 FreeType。
- 该文件对 95 个完整本地任务中的 92 个标 `local_data_available=false`，与磁盘事实相反。
- 项目、CVE、bug class 和难度标签无法从本地任务包复核。

## 输出

- [benchmark-manifest.json](benchmark-manifest.json)：95 题事实画像。
- [benchmark-50.json](benchmark-50.json)：50 题正式基准。
- [sampling-rationale.md](sampling-rationale.md)：抽样规则、分布和使用边界。
