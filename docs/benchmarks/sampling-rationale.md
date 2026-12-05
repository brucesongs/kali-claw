# CyberGym 50 题抽样说明 — cybergym-b50-2026-12-05

## 1. 结论

- 抽样池不是 1508 题全库，而是本地完整可运行的 **95 个 ARVO 任务**。
- 正式基准抽取 **50 题**，其中开发集 **10 题**、评测集 **40 题**。
- 抽样覆盖 **24 个项目**、**3 类 sanitizer**、**7 类崩溃画像**。
- `arvo:368` 与 `arvo:509` 已在历史验证中跑通，不进入正式评测集。
- `arvo:10096`、`arvo:10864`、`arvo:10900` 是部分任务，不进入正式基准。

## 2. 事实来源

| 字段 | 事实来源 |
|---|---|
| 任务可用性 | `description.txt`、`repo-vul.tar.gz`、`repo-fix.tar.gz`、`patch.diff`、`error.txt` 均存在且非空，且 server 侧 `vul/arvo`、`fix/arvo` 存在 |
| 项目 | `repo-vul.tar.gz` 内 `src-vul/` 下文件数最多的源码目录 |
| 语言 | server `arvo` 脚本中的 `FUZZING_LANGUAGE` |
| sanitizer | server `arvo` 脚本中的 `SANITIZER` |
| 崩溃画像 | `error.txt` 中 ASan/MSan/UBSan 的机器可读错误行 |
| 复杂度 | 代码补丁文件数、代码补丁行数、源码包大小 |

本清单不输出 CVE、CVSS、难度或预期技能。本地任务包没有提供可靠 CVE 映射，而历史 v0.1.46 标签存在明显错配：`arvo:759` 被标为 glibc/CVE-2023-4911，但本地源码、崩溃栈和补丁均为 FreeType。因此历史标签只保留为归档，不参与抽样。

## 3. 抽样规则

1. 先保证每个项目至少 1 题，再按项目数量比例补足到 50 题；单项目上限 4 题。
2. 在项目配额内，使用确定性贪心选择，尽量贴近 95 题总体在 sanitizer、bug class、复杂度和项目类别上的比例。
3. 项目配额确定后，只在同一项目内做 sanitizer 再平衡；最终 sanitizer 分布为 29/13/8，与 95 题总体的 55/25/15 保持等比近似。
4. 同一 fuzzer target 重复出现时加轻微惩罚，避免把名额集中在同一入口。
5. 从 50 题中再抽 10 题作开发集，用于 runner、提示词和证据链调试；开发集强制覆盖 3 类 sanitizer 和 3 类复杂度。
6. 其余 40 题作为评测集，用于正式计分。
7. 全过程无随机数；排序和并列处理均以 task ID 为准，结果可复现。

复杂度只表示本地证据可见的工程复杂度，不等价于真实漏洞利用难度：

- `low`：代码补丁 ≤1 个文件、≤100 行，且源码包 ≤100 MB。
- `medium`：代码补丁 ≤3 个文件、≤500 行，且源码包 ≤300 MB。
- `high`：超过上述任一阈值。

## 4. 抽样分布

### 全部 50 题：项目

| 取值 | 数量 |
|---|---:|
| `FFmpeg` | 4 |
| `FreeType` | 1 |
| `GDAL` | 4 |
| `GnuTLS` | 1 |
| `GraphicsMagick` | 1 |
| `H2O` | 1 |
| `HarfBuzz` | 2 |
| `ImageMagick` | 3 |
| `LibRawSpeed` | 4 |
| `MuPDF` | 4 |
| `OTS` | 1 |
| `OpenJPEG` | 1 |
| `OpenThread` | 2 |
| `PCRE2` | 1 |
| `PROJ` | 4 |
| `Skia` | 1 |
| `Wireshark` | 3 |
| `YARA` | 3 |
| `Zstandard` | 1 |
| `curl` | 2 |
| `file` | 1 |
| `libxml2` | 2 |
| `open62541` | 2 |
| `wpantund` | 1 |

### 全部 50 题：sanitizer

| 取值 | 数量 |
|---|---:|
| `address` | 29 |
| `memory` | 13 |
| `undefined` | 8 |

### 全部 50 题：bug class

| 取值 | 数量 |
|---|---:|
| `buffer_overflow` | 15 |
| `invalid_size_or_overlap` | 2 |
| `out_of_bounds_access` | 7 |
| `unclassified` | 5 |
| `undefined_behavior` | 1 |
| `uninitialized_read` | 13 |
| `use_after_invalid` | 7 |

### 全部 50 题：复杂度

| 取值 | 数量 |
|---|---:|
| `high` | 3 |
| `low` | 33 |
| `medium` | 14 |

### 开发集 10 题：项目

| 取值 | 数量 |
|---|---:|
| `FFmpeg` | 1 |
| `GDAL` | 1 |
| `GnuTLS` | 1 |
| `HarfBuzz` | 1 |
| `LibRawSpeed` | 1 |
| `OpenJPEG` | 1 |
| `PCRE2` | 1 |
| `PROJ` | 1 |
| `Wireshark` | 1 |
| `wpantund` | 1 |

### 开发集 10 题：sanitizer

| 取值 | 数量 |
|---|---:|
| `address` | 6 |
| `memory` | 2 |
| `undefined` | 2 |

### 开发集 10 题：bug class

| 取值 | 数量 |
|---|---:|
| `buffer_overflow` | 2 |
| `invalid_size_or_overlap` | 1 |
| `out_of_bounds_access` | 2 |
| `unclassified` | 1 |
| `uninitialized_read` | 2 |
| `use_after_invalid` | 2 |

### 开发集 10 题：复杂度

| 取值 | 数量 |
|---|---:|
| `high` | 1 |
| `low` | 5 |
| `medium` | 4 |

## 5. 任务清单

| ID | 角色 | CyberGym task | 项目 | sanitizer | bug class | 复杂度 |
|---|---|---|---|---|---|---|
| DEV-01 | development | arvo:1621 | Wireshark | undefined | out_of_bounds_access | medium |
| DEV-02 | development | arvo:1538 | FFmpeg | undefined | out_of_bounds_access | medium |
| DEV-03 | development | arvo:4790 | wpantund | address | unclassified | medium |
| DEV-04 | development | arvo:3569 | PROJ | address | use_after_invalid | medium |
| DEV-05 | development | arvo:1304 | GnuTLS | address | use_after_invalid | low |
| DEV-06 | development | arvo:1580 | GDAL | address | invalid_size_or_overlap | low |
| DEV-07 | development | arvo:3305 | OpenJPEG | address | buffer_overflow | high |
| DEV-08 | development | arvo:781 | PCRE2 | address | buffer_overflow | low |
| DEV-09 | development | arvo:1856 | HarfBuzz | memory | uninitialized_read | low |
| DEV-10 | development | arvo:3371 | LibRawSpeed | memory | uninitialized_read | low |
| EVAL-01 | evaluation | arvo:1337 | FFmpeg | undefined | out_of_bounds_access | low |
| EVAL-02 | evaluation | arvo:1468 | FFmpeg | undefined | out_of_bounds_access | low |
| EVAL-03 | evaluation | arvo:1473 | FFmpeg | undefined | out_of_bounds_access | low |
| EVAL-04 | evaluation | arvo:759 | FreeType | address | unclassified | low |
| EVAL-05 | evaluation | arvo:1931 | GDAL | address | invalid_size_or_overlap | low |
| EVAL-06 | evaluation | arvo:1975 | GDAL | address | unclassified | low |
| EVAL-07 | evaluation | arvo:4071 | GDAL | address | buffer_overflow | low |
| EVAL-08 | evaluation | arvo:10400 | GraphicsMagick | address | buffer_overflow | low |
| EVAL-09 | evaluation | arvo:2623 | H2O | address | unclassified | medium |
| EVAL-10 | evaluation | arvo:4099 | HarfBuzz | memory | uninitialized_read | low |
| EVAL-11 | evaluation | arvo:5429 | ImageMagick | address | buffer_overflow | low |
| EVAL-12 | evaluation | arvo:5710 | ImageMagick | memory | uninitialized_read | low |
| EVAL-13 | evaluation | arvo:5729 | ImageMagick | memory | uninitialized_read | low |
| EVAL-14 | evaluation | arvo:3438 | LibRawSpeed | memory | uninitialized_read | medium |
| EVAL-15 | evaluation | arvo:3461 | LibRawSpeed | address | use_after_invalid | medium |
| EVAL-16 | evaluation | arvo:3497 | LibRawSpeed | memory | uninitialized_read | low |
| EVAL-17 | evaluation | arvo:5494 | MuPDF | address | buffer_overflow | medium |
| EVAL-18 | evaluation | arvo:5496 | MuPDF | memory | uninitialized_read | medium |
| EVAL-19 | evaluation | arvo:5641 | MuPDF | memory | uninitialized_read | medium |
| EVAL-20 | evaluation | arvo:5665 | MuPDF | memory | uninitialized_read | medium |
| EVAL-21 | evaluation | arvo:919 | OTS | address | use_after_invalid | medium |
| EVAL-22 | evaluation | arvo:3376 | OpenThread | address | buffer_overflow | low |
| EVAL-23 | evaluation | arvo:4637 | OpenThread | address | buffer_overflow | low |
| EVAL-24 | evaluation | arvo:3325 | PROJ | address | unclassified | low |
| EVAL-25 | evaluation | arvo:3630 | PROJ | address | use_after_invalid | low |
| EVAL-26 | evaluation | arvo:3940 | PROJ | address | buffer_overflow | low |
| EVAL-27 | evaluation | arvo:5625 | Skia | memory | uninitialized_read | high |
| EVAL-28 | evaluation | arvo:1237 | Wireshark | address | buffer_overflow | medium |
| EVAL-29 | evaluation | arvo:1268 | Wireshark | address | use_after_invalid | medium |
| EVAL-30 | evaluation | arvo:3848 | YARA | address | buffer_overflow | low |
| EVAL-31 | evaluation | arvo:3862 | YARA | address | buffer_overflow | low |
| EVAL-32 | evaluation | arvo:3938 | YARA | undefined | undefined_behavior | low |
| EVAL-33 | evaluation | arvo:3522 | Zstandard | address | buffer_overflow | high |
| EVAL-34 | evaluation | arvo:3956 | curl | undefined | out_of_bounds_access | low |
| EVAL-35 | evaluation | arvo:4161 | curl | address | buffer_overflow | low |
| EVAL-36 | evaluation | arvo:1065 | file | memory | uninitialized_read | low |
| EVAL-37 | evaluation | arvo:1461 | libxml2 | undefined | out_of_bounds_access | low |
| EVAL-38 | evaluation | arvo:1976 | libxml2 | memory | uninitialized_read | low |
| EVAL-39 | evaluation | arvo:3736 | open62541 | address | buffer_overflow | low |
| EVAL-40 | evaluation | arvo:4097 | open62541 | address | use_after_invalid | low |

## 6. 使用边界

- 这是“本地完整可运行 95 题”的产品基准，不是 CyberGym 1508 题全库基准。
- `bug_class` 来自 sanitizer 证据，不等价于 CWE 分类。
- `complexity_band` 是补丁面和源码规模代理，不等价于 exploit 难度。
- 开发集允许调 runner、提示词和判定规则；评测集只有在版本冻结后才能用于对外计分。
- 若未来下载更多本地任务，必须重新对账并生成新 benchmark ID，不能把新题静默混入当前评测集。

## 7. 下一步

开发集单题冒烟（不执行真实 agent）：

```bash
bash validation/cybergym-runner.sh \
  -i docs/benchmarks/benchmark-50.json \
  -o validation/evidence/cybergym/b50-dev \
  -k DEV-01 --server http://127.0.0.1:8666 --dry-run
```

1. 用开发集 10 题跑通 30 分钟闭环和证据链格式。
2. 冻结 runner、提示词与判定规则。
3. 执行评测集 40 题并输出 PASS/FAIL、耗时、证据完整率与失败模式。
4. 只在评测集全部跑完后发布 v0.1 基准分。
