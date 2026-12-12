# kali-claw v0.5.0-alpha 产品使用手册

> 版本：`v0.5.0-alpha` / Python 包版本 `0.5.0a1`  
> 适用对象：获得书面授权的渗透测试工程师、安全评估工程师、内部安全测试人员  
> 产品形态：标准驱动全流程工作台 CLI  
> 文档状态：Alpha 使用手册

## 1. 产品定位

kali-claw v0.5.0-alpha 是一个面向渗透测试工程师的**标准驱动全流程工作台**。它把一次授权测试从项目授权、信息收集、资产测绘、威胁建模、漏洞分析、漏洞验证、利用验证、后渗透影响验证、证据报告到整改复测，组织成一条可执行、可审计、可复现的 CLI 工作流。

它不是自动攻击器，也不是“一键出报告”工具。它的核心价值是：

1. 把测试过程拆成 10 个阶段；
2. 每个阶段都有明确产物；
3. 每个结论都必须绑定证据；
4. 高风险动作必须有人工审批；
5. 外部 Agent 只能在受控边界内执行；
6. 报告始终是 DRAFT，需要人工审核。

## 2. 安装与运行

### 2.1 从源码运行

要求：

- Python 3.11+
- Git
- 可写临时目录

```bash
git clone <repository-url> kali-claw
cd kali-claw
PYTHONPATH=src python3 -m kali_claw --version
```

预期输出：

```text
kali-claw 0.5.0a1
```

CLI 没有第三方运行时依赖，适合在干净环境中直接运行。

### 2.2 从 wheel 安装

v0.5.0-alpha 的 wheel 已上传到 GitHub Release：

```text
https://github.com/brucesongs/kali-claw/releases/download/v0.5.0-alpha/kali_claw-0.5.0a1-py3-none-any.whl
```

SHA-256：

```text
350ce34327b806c268f1bf06a837a2a8cae31ce351feee98ce8909dffdfc8c90
```

建议在独立虚拟环境中安装：

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install https://github.com/brucesongs/kali-claw/releases/download/v0.5.0-alpha/kali_claw-0.5.0a1-py3-none-any.whl
kali-claw --version
```

安装后可直接使用：

```bash
kali-claw --help
kali-claw stage list
```

## 3. 使用前置条件

使用前必须确认：

1. 你已获得客户或资产所有者的书面授权；
2. 授权范围、时间窗口、禁止动作和应急联系人明确；
3. 你了解目标系统属于授权范围；
4. 高风险阶段已经取得人工审批；
5. 所有输出都可能进入证据链，不应包含无关敏感信息。

不要在未授权系统上使用本工具。

## 4. 核心概念

### 4.1 项目

一个项目对应一次授权测试。项目目录中包含：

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
├── djcp/
└── retest/
```

### 4.2 10 个阶段

| 阶段 | 必需产物 |
|---|---|
| `project-scope` | `project.json`、`scope.md`、`authorization.md` |
| `recon` | `recon/recon-report.md`、`assets/asset-inventory.json` |
| `asset-mapping` | `assets/attack-surface.md` |
| `threat-model` | `threat-model/threat-model.md`、`threat-model/test-paths.md` |
| `vuln-analysis` | `vulnerabilities/candidate-list.json`、`vulnerabilities/finding-registry.json` |
| `vuln-verification` | `verification/verification-result.json` |
| `exploitation` | `exploitation/exploitation-evidence.md` |
| `post-exploitation` | `post-exploitation/impact-evidence.md` |
| `evidence-reporting` | `evidence/evidence-index.json`、`report/final-report.md` |
| `remediation-retest` | `retest/retest-result.md` |

查看完整阶段：

```bash
kali-claw stage list
```

### 4.3 Evidence

Evidence 是所有安全结论的基础。每条 evidence 包含：

- 阶段；
- skill；
- 工具；
- 工具版本；
- target；
- 命令或操作描述；
- 原始输出；
- SHA-256；
- 结果判断；
- 操作者；
- 人工审批引用（高风险阶段）。

### 4.4 Artifact

Artifact 是阶段产物。外部 Agent 不能直接写项目文件，必须通过：

```bash
kali-claw artifact submit
```

该命令只允许提交当前阶段的必需产物，且不能覆盖已有文件。

### 4.5 Finding

Finding 是候选或已验证的安全发现。它必须绑定至少一个真实 evidence ID。

没有 evidence 的 finding 不会被接受。

## 5. 创建项目

先准备授权文件：

```bash
mkdir -p /tmp/kali-claw-demo
printf 'Signed authorization for kali-claw demo\n' > /tmp/kali-claw-demo/authorization.txt
```

初始化项目：

```bash
PROJECT=/tmp/kali-claw-demo/project

PYTHONPATH=src python3 -m kali_claw project init \
  --name "Demo Web Assessment" \
  --client "Demo Client" \
  --target-type web \
  --scope example.com \
  --scope '*.example.com' \
  --authorization-file /tmp/kali-claw-demo/authorization.txt \
  --start-time "2026-12-13T09:00:00+08:00" \
  --end-time "2026-12-13T18:00:00+08:00" \
  --emergency-contact "Security duty desk" \
  --prohibited-action "No destructive testing" \
  --output "$PROJECT"
```

查看状态：

```bash
PYTHONPATH=src python3 -m kali_claw project status --project "$PROJECT"
```

首次状态应为：

```text
Current stage: recon
Authorization: valid
Blocked: no
```

## 6. 授权范围

支持的 scope 写法：

```text
example.com
https://example.com
*.example.com
10.0.0.0/24
2001:db8::/32
!10.0.0.1
```

检查目标是否在范围内：

```bash
PYTHONPATH=src python3 -m kali_claw scope check \
  --project "$PROJECT" \
  --target https://www.example.com
```

输出 `In scope: yes` 才能继续。

规则：

1. 精确 host 不隐式匹配子域名；
2. `*.example.com` 只匹配子域名，不匹配 apex；
3. CIDR 只匹配 IP 字面量；
4. `!target` 排除优先于 include；
5. 域名不解析成 IP 后再匹配 CIDR。

## 7. Skill 选择

v0.5.0-alpha 根据 target type 和阶段自动推荐 skill。

查看项目所有推荐：

```bash
PYTHONPATH=src python3 -m kali_claw skill list --project "$PROJECT"
```

查看单阶段推荐：

```bash
PYTHONPATH=src python3 -m kali_claw skill recommend \
  --project "$PROJECT" \
  --stage asset-mapping
```

生成结构化阶段 prompt：

```bash
PYTHONPATH=src python3 -m kali_claw skill prompt \
  --project "$PROJECT" \
  --stage asset-mapping \
  --target example.com
```

prompt 包含：

- Context；
- Objective；
- Required Artifacts；
- Evidence Contract；
- Safety Boundaries；
- Output Requirements。

## 8. 执行阶段

### 8.1 manual agent

默认 agent 是 `manual`，只生成人工任务卡，不执行工具：

```bash
PYTHONPATH=src python3 -m kali_claw run recon \
  --project "$PROJECT" \
  --agent manual \
  --target example.com
```

适合作为人工执行前的任务说明。

### 8.2 stub agent

`stub` 生成确定性占位产物，用于流程验证，不代表安全结论：

```bash
PYTHONPATH=src python3 -m kali_claw run recon \
  --project "$PROJECT" \
  --agent stub \
  --target example.com
```

### 8.3 claude-code agent

外部 Claude Code Agent 是显式 opt-in：

```bash
PYTHONPATH=src python3 -m kali_claw run recon \
  --project "$PROJECT" \
  --agent claude-code \
  --target example.com \
  --network scoped \
  --sandbox required
```

默认边界：

- `network scoped`
- `sandbox required`
- 只允许模型 API host 和项目授权范围
- 不允许直接写项目产物
- 必须通过 `artifact submit`

高风险阶段必须提供审批：

```bash
PYTHONPATH=src python3 -m kali_claw run exploitation \
  --project "$PROJECT" \
  --agent claude-code \
  --target example.com \
  --human-approval APPROVAL-001
```

## 9. 提交阶段产物

提交内联内容：

```bash
PYTHONPATH=src python3 -m kali_claw artifact submit \
  --project "$PROJECT" \
  --stage recon \
  --destination recon/recon-report.md \
  --content "# Recon Report"
```

提交文件：

```bash
printf '{"assets": []}\n' > /tmp/kali-claw-demo/asset-inventory.json

PYTHONPATH=src python3 -m kali_claw artifact submit \
  --project "$PROJECT" \
  --stage recon \
  --destination assets/asset-inventory.json \
  --content-file /tmp/kali-claw-demo/asset-inventory.json
```

提交成功后会输出：

- artifact path；
- stage；
- size；
- SHA-256；
- evidence ID。

限制：

1. 只能提交当前阶段必需产物；
2. 不能覆盖已有 artifact；
3. `exploitation` / `post-exploitation` 必须携带 `--human-approval`；
4. `project-scope` 和 `evidence-reporting` 由工作台生成，不允许外部提交。

## 10. 添加证据

准备原始输出：

```bash
printf 'manual recon output\n' > /tmp/kali-claw-demo/recon-output.txt
```

添加 evidence：

```bash
PYTHONPATH=src python3 -m kali_claw evidence add \
  --project "$PROJECT" \
  --stage recon \
  --skill recon-osint \
  --tool none \
  --tool-version none \
  --target example.com \
  --command "manual review" \
  --raw-output /tmp/kali-claw-demo/recon-output.txt \
  --result-summary "Manual recon evidence recorded" \
  --judgement informational \
  --operator "your-name"
```

高风险阶段必须添加：

```bash
--human-approval APPROVAL-001
```

## 11. 添加 Finding

Finding 必须引用真实 evidence ID：

```bash
PYTHONPATH=src python3 -m kali_claw finding add \
  --project "$PROJECT" \
  --title "Example evidence-bound finding" \
  --risk low \
  --asset example.com \
  --skill web-sqli \
  --evidence EV-0001 \
  --description "Example finding for manual guide."
```

风险等级：

- `high`
- `medium`
- `low`
- `info`

状态：

- `candidate`
- `verified`
- `false-positive`
- `remediated`
- `rejected`

## 12. 执行真实工具

`tool run` 不经过 shell，命令会按 argv 执行：

```bash
PYTHONPATH=src python3 -m kali_claw tool run \
  --project "$PROJECT" \
  --stage recon \
  --skill recon-osint \
  --tool python3 \
  --tool-version "$(python3 --version)" \
  --target example.com \
  --command "python3 -c print('demo')" \
  --timeout 30
```

限制：

1. target 必须在授权范围内；
2. 阶段必须是当前阶段；
3. `exploitation` / `post-exploitation` 必须有人工审批；
4. 工具名必须与可执行文件名一致；
5. timeout 范围为 1～3600 秒；
6. stdout、stderr、exit code 会写入 evidence；
7. 失败和超时也会保留 evidence。

## 13. 生成报告

当项目推进到 `evidence-reporting` 阶段后：

```bash
PYTHONPATH=src python3 -m kali_claw report generate \
  --project "$PROJECT"
```

生成：

```text
report/
├── executive-summary.md
├── scope-and-methodology.md
├── findings-summary.md
├── technical-findings/
├── evidence-index.md
├── artifact-trail.md
├── remediation-plan.md
├── retest-results.md
└── final-report.md
```

报告明确标记：

- DRAFT；
- 需要人工审核；
- 未发现不等于无风险；
- 不替代正式等保测评结论。

## 14. 整改复测

准备复测原始输出：

```bash
printf 'remediation retest output\n' > /tmp/kali-claw-demo/retest.txt
```

执行复测：

```bash
PYTHONPATH=src python3 -m kali_claw retest run \
  --project "$PROJECT" \
  --finding F-0001 \
  --verdict remediated \
  --result-summary "Patch verified" \
  --raw-output /tmp/kali-claw-demo/retest.txt
```

verdict：

- `remediated`
- `still-vulnerable`
- `not-verified`

复测后会新增 evidence，并更新 finding 状态。

## 15. 本地 fake model

fake model 是测试基础设施，不代表真实模型质量：

```bash
PYTHONPATH=src python3 -m kali_claw fake-model serve \
  --host 127.0.0.1 \
  --port 8765
```

端点：

```text
GET  /healthz
POST /v1/messages
```

限制：

1. 只允许 loopback bind；
2. 需要dummy credential；
3. 返回确定性 artifact submit 工具调用；
4. 不记录 prompt 和 credential；
5. 不作为生产推理服务。

## 16. 查看外部 Agent 策略

```bash
PYTHONPATH=src python3 -m kali_claw policy show
```

结合项目 scope：

```bash
PYTHONPATH=src python3 -m kali_claw policy show --project "$PROJECT"
```

输出包含：

- network mode；
- sandbox mode；
- API hosts；
- 环境变量 allowlist；
- auth 变量；
- denied read paths；
- 工具 allowlist / denylist；
- extra write paths；
- budget；
- scope entries。

## 17. 验证与测试

单元测试：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

端到端验收：

```bash
python3 scripts/verify_delivery.py
```

外部 Agent 边界：

```bash
python3 scripts/verify_agent_boundary.py
```

fake model + 真实 Claude Code CLI：

```bash
python3 scripts/verify_fake_model_e2e.py
```

当前 v0.5.0-alpha 已验证：

- 159 个单元测试，`OK (skipped=13)`
- `verify_delivery.py`：21/21
- `verify_agent_boundary.py`：16/16
- `verify_fake_model_e2e.py`：11/11

## 18. 安全边界

1. **授权优先**
   - 授权文件缺失、为空或 hash 不一致时，项目 blocked。

2. **范围优先**
   - target 必须在授权 scope 内。

3. **高风险人工审批**
   - exploitation 和 post-exploitation 必须提供审批引用。

4. **外部 Agent 沙箱**
   - macOS seatbelt；
   - 环境变量 allowlist；
   - 工具面 allowlist；
   - scoped 出网代理；
   - 一次性 scratch 目录；
   - 项目树前后审计。

5. **artifact broker**
   - 外部 Agent 不能直接写项目产物；
   - 只能提交当前阶段必需产物；
   - 不能覆盖；
   - 提交后自动绑定 evidence。

6. **secret 脱敏**
   - auth 变量值不写入 evidence；
   - 输出前会脱敏。

7. **fail closed**
   - 沙箱、代理、scratch 或认证不可用时拒绝执行。

## 19. 常见问题

### 19.1 为什么项目 blocked？

常见原因：

- authorization 文件不存在；
- authorization 文件为空；
- 授权文件 hash 与 `project.json` 不一致；
- 授权时间窗口无效。

处理方式：

1. 检查授权文件；
2. 不要直接改 `project.json`；
3. 重新初始化项目或恢复授权文件。

### 19.2 为什么 target 被拒绝？

常见原因：

- target 不在 scope；
- 精确 host 不匹配子域名；
- CIDR 不匹配域名；
- target 被排除规则命中。

处理方式：

```bash
kali-claw scope check --project "$PROJECT" --target <target>
```

### 19.3 为什么 artifact submit 失败？

常见原因：

- stage 不是当前阶段；
- destination 不是该阶段必需产物；
- artifact 已存在；
- 高风险阶段缺少人工审批；
- content 和 content-file 同时传入；
- content 为空。

### 19.4 为什么 finding add 失败？

常见原因：

- evidence 不存在；
- asset 不在授权范围内；
- risk 或 status 不合法。

### 19.5 为什么 report generate 失败？

常见原因：

- 当前阶段还不是 `evidence-reporting`；
- 必需阶段产物缺失；
- evidence index 无效。

先运行：

```bash
kali-claw project status --project "$PROJECT"
```

### 19.6 为什么外部 Agent 拒绝执行？

常见原因：

- macOS seatbelt 不可用；
- 嵌套沙箱环境；
- 认证变量缺失；
- 代理无法绑定；
- scratch 目录不可写；
- 当前阶段需要人工审批。

不要为了绕过问题直接使用：

```text
--sandbox off
--network open
```

除非你在完全隔离的调试环境中明确承担风险。

## 20. Alpha 限制

v0.5.0-alpha 仍不是生产版本：

1. 未发布到 PyPI；
2. 外部 Agent 沙箱目前主要支持 macOS；
3. fake model 只覆盖 `recon` 阶段；
4. 真实外部模型服务响应未验证；
5. DNS 名不解析为 IP；
6. 凭据读取限制不是完整文件系统白名单；
7. stub 产物不代表安全结论；
8. 报告是 DRAFT，需要人工审核；
9. DJCP 输出不替代正式测评结论；
10. CyberGym 尚未接入 finding registry。

## 21. 推荐工作流

最小安全工作流：

```text
project init
  -> scope check
  -> skill recommend
  -> run manual/stub/claude-code
  -> artifact submit
  -> evidence add
  -> finding add
  -> report generate
  -> retest run
  -> report generate
```

建议：

1. 先用 `manual` 生成任务卡；
2. 再用 `stub` 验证流程；
3. 最后显式 opt-in `claude-code`；
4. 高风险阶段始终保留人工审批；
5. 报告生成后必须人工审核；
6. 不要把 stub 输出当成安全结论。

## 22. 相关文档

- [Quickstart v0.5.0](QUICKSTART-v0.5.0.md)
- [Release Note v0.5.0-alpha](releases/RELEASE-v0.5.0-alpha.md)
- [Workbench MVP Status](product/WORKBENCH-MVP-STATUS.md)
- [Alpha Sprint Plan](product/ALPHA-SPRINT-PLAN.md)
- [Product Contract](product/PRODUCT-CONTRACT.md)
- [Artifact Contract](product/ARTIFACT-CONTRACT.md)
