# SKILL 能力缺口分析 — 基于 2026-12-20 PAM 渗透测试

> 分析对象：2026-12-20 一次授权内的产品线渗透测试归档（已脱敏，原始路径不记录）
> 测试规模：7 个 Web 应用 / 6,590 次请求 / 957 条路径 100% 覆盖 / 45 个缺陷（2C/11H/20M/12L）
> 分析日期：2026-12-21 ｜ 编制：kali-claw

---

## 0. 结论

| 类型 | 对象 | 一句话理由 |
|---|---|---|
| **新建** | `api-auth-signing-bypass` | 自定义签名 API 是标准扫描器的盲区，140 个 SKILL 无一覆盖 |
| **升级** | `web-access-control` | 缺"双账号角色差分 + 合法参数复测"方法论 |
| **升级** | `verification-loop` | 缺"授权校验后置"这一具体假阳性模式 |
| **升级** | `secret-management-attack` | 前端 bundle 私钥提取与解密只有一句话提及 |
| **升级** | `api-security` | 缺方法混淆（PATCH→GET）、预鉴权解析器、自定义签名 |
| **升级** | `pam-privilege-attack` | 厂商绑定，缺通用 PAM 测试框架 |
| **升级** | `browser-qa` | 缺算术验证码自动化 |
| **升级** | `logging-monitoring` | 缺"哪些操作不留痕"的审计盲区矩阵 |
| **元数据修复** | `pam-privilege-attack`、`username-enumeration` | 描述与实际能力不符，导致选型误判 |

**优先级**：P0 = 角色差分 + 授权后置假阳性（直接影响越权判定的准确性）；P1 = 自定义签名、前端私钥、方法混淆；P2 = 验证码、审计盲区、元数据。

---

## 1. 事实基础

### 1.1 测试中实际使用的 SKILL（32/140）

| 层级 | SKILL |
|---|---|
| Tier 1 核心 | crypto-attacks、secret-management-attack、insecure-design、web-auth-bypass、api-security、web-access-control |
| Tier 2 高价值 | web-deserialization、web-sqli、web-xss、web-ssrf、identity-provider-attack、password-attack、privilege-escalation |
| Tier 3 支撑 | engagement-manager、verification-loop、detection-engineering、pentest-reporting、recon-osint、network-pentest、browser-qa、safety-guard |
| 明确排除 | 108 个（5G/6G、区块链、汽车、工控、蓝牙等与目标无关领域） |

### 1.2 测试暴露的能力缺口

| # | 缺口 | 测试证据 | 现有覆盖 | 结论 |
|---|---|---|---|---|
| 1 | 自定义签名 API（MD5+RSA、时间戳、秒级 Token） | 标准扫描器全部 401，自研 auto.py/lib.py/runner.py 才跑完 957 条路径 | `api-security` 只覆盖 JWT/算法混淆/重放，无 apiSign、无签名绕过 | **新建** |
| 2 | 前端 bundle 私钥提取与解密 | 前端硬编码 RSA 私钥（已解出真实数据）；应用列表接口泄露私钥 | `secret-management-attack` 仅一句 "Live JS bundles, sourcemaps, HTML \| Crawl + extract"，无深度指南 | **升级** |
| 3 | 双账号角色差分 + 合法参数复测 | 29 端点 × 双账号；67 个"未鉴权端点"全是假阳性 | `web-access-control` 有 RBAC/越权，但无"合法参数复测"流程 | **升级** |
| 4 | 授权校验后置导致的假阳性 | 空参数请求被参数校验拦截，返回业务错误而非 403 | `verification-loop` 有假阳性分类，但无此模式 | **升级** |
| 5 | 方法混淆（PATCH 全局按 GET 处理） | PATCH 方法全局按 GET 处理 | `api-security` 有 method tampering，但无"全局降级"模式 | **升级** |
| 6 | 预鉴权解析器（fastjson 先于 Handler 鉴权） | fastjson 前置解析器先于 Handler 鉴权 | 无覆盖 | **升级** |
| 7 | 审计盲区（哪些操作不留痕） | 枚举、提密尝试、越权探测 0 日志 | `logging-monitoring` 有 log blind spots，但无"操作 × 日志"矩阵 | **升级** |
| 8 | 端点全量提取（前缀白名单漏掉命名空间） | 覆盖率 66%→100%，漏掉开放 SDK 整块命名空间，私钥泄露藏在那里 | `recon-osint`/`api-security` 有 endpoint enumeration，但无"全量字符串提取"方法 | **升级** |
| 9 | 算术验证码自动化 | 算术验证码可自动化，人工 OCR 是瓶颈 | `browser-qa` 只检测 captcha 元素，无识别/绕过 | **升级** |
| 10 | PAM 厂商绑定 | `pam-privilege-attack` 只支持 CyberArk/BeyondTrust/Delinea 等，国产/自研 PAM 不在列 | 厂商绑定，无通用框架 | **升级** |
| 11 | 技能名实不符 | `username-enumeration` 实为 OSINT 工具（Sherlock/Maigret） | 描述误导 | **元数据修复** |

---

## 2. 新建 SKILL 建议

### 2.1 `api-auth-signing-bypass`

**为什么新建而不是升级 `api-security`**

`api-security` 的定位是 OWASP API Top 10（BOLA、批量赋值、资源消耗、JWT）。自定义签名是另一套技术栈：签名算法识别、时间戳/nonce 窗口、签名绕过、短 Token 下的自动化、反扫描器对抗。硬塞进 `api-security` 会让它变成"什么都有、什么都不深"。独立成 SKILL 更符合"一个技能一个领域"的库结构。

**范围**

- 签名算法识别：MD5+RSA、HMAC、AES、自定义拼接
- 签名要素分析：timestamp、nonce、sign、appKey、token 的组合方式
- 重放窗口：时间戳容差、nonce 去重、Token 生命周期
- 签名绕过：空签名、算法降级、参数顺序、大小写、URL 编码、重复参数
- 短 Token 自动化：自动重登、Token 缓存、请求队列
- 反扫描器对抗：为什么 nmap/sqlmap/ffuf/nuclei 会集体 401
- 自研框架模式：签名器、重试器、落盘器、证据链

**核心章节建议**

1. 签名机制识别（从 JS bundle / 抓包 / 文档反推算法）
2. 签名绕过测试矩阵（算法 / 参数 / 编码 / 顺序 / 空值）
3. 时间戳与重放窗口
4. 短 Token 自动化框架（参考 12-20 的 auto.py/lib.py/runner.py）
5. 反扫描器对抗与自研工具链
6. Defense Triple（检测规则 / 防御 / 绕过）
7. 测试用例（TC-SB-001 ~ TC-SB-015）

**与 `api-security` 的边界**

| | `api-security` | `api-auth-signing-bypass` |
|---|---|---|
| 关注点 | API 的授权、输入、资源 | API 的签名与防重放 |
| 典型发现 | BOLA、批量赋值、JWT 算法混淆 | 签名绕过、重放、时间戳窗口 |
| 工具 | Burp、 Autorize、自定义脚本 | 签名器、重放器、自动化框架 |

---

## 3. 升级建议（按优先级）

### P0-1 `web-access-control` — 角色差分 + 合法参数复测

**新增 guide**：`role-differential-testing-guide.md`

**核心内容**：

1. **双账号矩阵**：高权限 + 低权限，逐端点对比响应（状态码、字段、数据量）
2. **合法参数复测**：空参数只用于标记可疑；必须用合法参数复测，观察 403 或业务错误
3. **副作用判定**：只有"合法参数 + 非 403 + 有副作用"才算越权
4. **数据范围对比**：授权 4 个实得 29 个（水平越权）；低权限读到高权限映射（垂直越权）
5. **常见假阳性**：授权校验后置于参数校验、SPA fallback 返回 200、WAF 拦截返回业务错误

**新增 test cases**：TC-RD-001 ~ TC-RD-010（双账号矩阵、合法参数复测、副作用验证、数据范围对比）

### P0-2 `verification-loop` — 授权校验后置假阳性模式

**新增 guide**：`auth-order-false-positive-guide.md`

**核心内容**：

1. **模式识别**：空参数 → 参数校验先拦截 → 返回业务错误（非 403）→ 误判"未鉴权"
2. **正确流程**：空参数探测 → 标记可疑 → 合法参数复测 → 观察 403/业务错误 → 副作用确认
3. **判定矩阵**：
   - 合法参数 + 403 → 已鉴权（假阳性）
   - 合法参数 + 非 403 + 无副作用 → 需进一步分析
   - 合法参数 + 非 403 + 有副作用 → 真越权
4. **统计口径**：假阳性必须在报告中披露（12-20 披露了 67 个）

### P1-1 `secret-management-attack` — 前端 bundle 私钥提取与解密

**新增 guide**：`frontend-bundle-secret-extraction-guide.md`

**核心内容**：

1. **bundle 资产发现**：JS chunk、source map、webpack/vite 产物、内联配置
2. **密钥识别**：PEM 头、Base64 私钥、`privateKey`/`appKey`/`secret` 字段、RSA 参数（n/e/d）
3. **配对验证**：用公钥加密 → 私钥解密，或用私钥签名 → 公钥验签
4. **密文解密**：抓包获取传输密文，用提取的私钥解密，验证数据真实性
5. **接口泄露**：应用列表 / 配置接口返回 `privateKey` 字段
6. **防御**：私钥永不下发前端；服务端代理；密钥轮换；接口字段白名单

**新增 test cases**：TC-FS-001 ~ TC-FS-008

### P1-2 `api-security` — 方法混淆 + 预鉴权解析器

**新增 guide**：`method-confusion-and-preauth-parser-guide.md`

**核心内容**：

1. **方法混淆**：PATCH 全局按 GET 处理；OPTIONS/HEAD/TRACE 的异常路由；方法覆盖头（X-HTTP-Method-Override）
2. **预鉴权解析器**：fastjson/Jackson 先于 Handler 鉴权；反序列化发生在鉴权之前；类型混淆触发 400 System Error
3. **批量赋值**：已有覆盖，补充 `privateKey`/`role`/`isAdmin` 等敏感字段
4. **JSON 解析组件**：版本泄露、safeMode、autoType 绕过

### P1-3 `pam-privilege-attack` — 通用化

**改造方向**：

1. **保留厂商章节**：CyberArk/BeyondTrust/Delinea 等已有内容不动
2. **新增通用框架章节**：认证层 → 授权层 → 提取层 → 代理层 → 轮换层（五层框架），厂商无关
3. **新增通用测试用例**：TC-PM-G001 ~ TC-PM-G010（账号枚举、越权、凭据导出、会话代理、审计盲区）
4. **新增"不适用"声明**：明确本技能不覆盖未列出的国产/自研 PAM，避免再次误选
5. **新增参考实现对比**：12-20 的 x 系列产品（RSA-OAEP-256、服务端密钥、登录限流、合规证书）作为正面参考

### P2-1 `browser-qa` — 算术验证码自动化

**新增 guide**：`arithmetic-captcha-automation-guide.md`

**核心内容**：Playwright 定位验证码元素 → 算术表达式识别（OCR / 模板匹配 / 大模型） → 自动填写 → 登录成功判定 → 证据留存

### P2-2 `logging-monitoring` — 审计盲区矩阵

**新增 guide**：`audit-blind-spot-matrix-guide.md`

**核心内容**：

| 操作 | 应记录 | 常见盲区 |
|---|---|---|
| 登录失败 | ✅ | 只记成功，不记失败 |
| 越权探测 | ✅ | 401/403 不落日志 |
| 枚举 | ✅ | 不存在的用户不记录 |
| 凭据导出 | ✅ | 只记操作，不记目标对象 |
| 配置变更 | ✅ | 不记变更前后值 |

### P2-3 `recon-osint` — 全量端点提取

**新增 guide**：`full-string-endpoint-extraction-guide.md`

**核心内容**：JS bundle 全量字符串提取 → 正则匹配路径 → 去重 → 前缀白名单的反模式 → 覆盖率自查（632/957 → 957/957）

---

## 4. 元数据修复

| SKILL | 问题 | 修复 |
|---|---|---|
| `pam-privilege-attack` | description 只列国外厂商，未声明"不覆盖未列出厂商" | 加 "vendor-bound; generic/domestic PAM not covered — use the 5-layer framework only" |
| `username-enumeration` | 名字像 Web 登录枚举，实为 OSINT（Sherlock/Maigret） | description 加 "OSINT username profiling only — not web login enumeration; use web-auth-bypass TC-B001 for login oracles" |

---

## 5. 实施与验证

### 5.1 版本号建议

| 类型 | 版本 |
|---|---|
| 新建 SKILL | v0.1.0（首版），稳定后 v0.2.0.2 |
| 增量升级（加 guide/test cases） | v0.2.0.3 |
| 结构升级（加章节/改框架） | v0.3.0.0 |

### 5.2 质量门

- `validation/skill-lint.py`：0 error / 0 warning
- `payloads.md` / `test-cases.md`：语法与格式校验
- Defense Triple：Detection Methods + Defense Evasion + Defense Perspective（`verification-loop` 等豁免项除外）
- 新增 SKILL 需补 `SKILL_INDEX.json` 与 `SKILL_REMEDIATION_LIST.json`

### 5.3 验证方式

- 用 12-20 的归档做回归：新增/升级后的 SKILL 能否复现前端私钥泄露、应用列表私钥泄露、上传删除越权、数据范围越权、方法混淆、预鉴权解析器、审计盲区
- 用 `verification-loop` 的新流程重跑 67 个假阳性，确认能全部识别
- 用 `web-access-control` 的新矩阵重跑 29 个端点 × 双账号，确认判定一致

---

## 6. 一句话总结

这次测试最大的收获不是 45 个洞，而是**暴露了 SKILL 库的三个结构性缺口**：自定义签名（无覆盖）、前端私钥（覆盖太浅）、角色差分（有概念无流程）。补上这三个，下一次同类目标的测试效率和质量都会明显提升。

---

## 7. 实施状态（2026-12-22）

| # | 项目 | 状态 | 产出 |
|---|---|---|---|
| 1 | `api-auth-signing-bypass` 新建 | ✅ 完成 | SKILL.md + 4 guides + payloads + 12 test cases + evidence |
| 2 | `web-access-control` 角色差分 | ✅ 完成 | role-differential-testing-guide.md + TC-C014–018 |
| 3 | `verification-loop` 授权后置假阳性 | ✅ 完成 | auth-order-false-positive-guide.md + TC-VL-009/010 |
| 4 | `secret-management-attack` 前端私钥 | ✅ 完成 | frontend-bundle-secret-extraction-guide.md + TC-SM-019–026 |
| 5 | `api-security` 方法混淆/预鉴权解析器 | ✅ 完成 | method-confusion-and-preauth-parser-guide.md + TC-G001–006 |
| 6 | `pam-privilege-attack` 通用化 | ✅ 完成 | generic-pam-testing-framework-guide.md + TC-PM-G001–010 + VENDOR-BOUND 声明 |
| 7 | `browser-qa` 算术验证码 | ✅ 完成 | arithmetic-captcha-automation-guide.md + TC-BQ-011 |
| 8 | `logging-monitoring` 审计盲区 | ✅ 完成 | audit-blind-spot-matrix-guide.md + TC-LM-011 |
| 9 | `recon-osint` 全量端点提取 | ✅ 完成 | full-string-endpoint-extraction-guide.md + TC-RECON-012 |
| 10 | `username-enumeration` 元数据 | ✅ 完成 | 描述改为 OSINT-only |
| 11 | 索引/手册/计数同步 | ✅ 完成 | SKILL_INDEX.json 141、SKILL_HANDBOOK、DOMAIN_MATRIX、README/AGENTS/TOOLS/QUICK_REFERENCE |

**验证**：lint 141/141（0/0）；`tests.test_skills` 11/11 OK；13 个新增/修改文件的 Python 片段 `ast.parse` 0 语法错误。

**遗留**：`SKILL_REMEDIATION_LIST.json` 是 2026-08-05 的历史审计快照（137 技能），未更新——它是历史记录而非实时注册表，实时注册表以 `docs/SKILL_INDEX.json` 为准。
