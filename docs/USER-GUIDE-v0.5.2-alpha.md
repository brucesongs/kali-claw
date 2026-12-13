# kali-claw v0.5.2-alpha Web UI 中英文产品使用手册

> 适用版本：**v0.5.2-alpha** / Python package version `0.5.2a1`
> 使用对象：已获得书面授权的渗透测试工程师
> 运行形态：本机单用户 Web 工作台，支持中英文界面切换

本手册说明 v0.5.2-alpha Web UI 的中英文切换范围、使用方法、错误提示行为和安全边界。v0.5.2-alpha 不改变 v0.5.1-alpha 的领域模型，不新增第二套执行路径，也不放松授权、范围、沙箱、CSRF 或人工审批约束。

## 1. 产品定位

kali-claw 是面向渗透测试工程师的标准驱动全流程工作台。国际技术流程采用 PTES，国内流程保留等级保护测评辅助视角。Web UI 用于让工程师在本机浏览器中查看项目状态、执行阶段、提交 artifact、查看 evidence、记录 finding 和生成报告。

CyberGym / PoC 复现仍是漏洞验证模块，不因语言切换改变产品定位。

## 2. 版本与运行

### 2.1 验证版本

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

预期输出：

```text
kali-claw 0.5.2a1
```

### 2.2 启动 Web UI

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

浏览器访问：

```text
http://127.0.0.1:8765/
```

默认只允许 loopback。不要将 alpha Web UI 暴露到局域网或公网。

## 3. 中英文界面切换

### 3.1 默认语言与 URL 参数

默认界面语言为简体中文：

```text
http://127.0.0.1:8765/
http://127.0.0.1:8765/?lang=zh-CN
```

切换 English：

```text
http://127.0.0.1:8765/?lang=en-US
```

规则：

1. 只支持 `zh-CN` 和 `en-US`。
2. 缺少 `lang` 参数时使用 `zh-CN`。
3. `lang` 值非法时回退到 `zh-CN`，不得报错进入不可用状态。
4. 页面刷新后保持当前语言。
5. 单页应用内部切换 Dashboard、Stage Board、Evidence 等页面时保持当前语言。
6. 语言只作为显示元数据，不参与文件路径、项目路径、shell 参数、报告内容或 evidence 内容。
7. URL 是语言状态的唯一来源，v0.5.2-alpha 不把语言偏好写入浏览器持久化存储。
8. 参数名和取值大小写敏感，必须精确匹配 `lang`、`zh-CN`、`en-US`。

### 3.2 本地化范围

以下界面内容会随语言切换：

- 导航标签
- 页面标题和小节标题
- 字段标签
- 操作按钮
- 加载、空态和完成状态
- job 状态标签
- 阶段和高风险提示
- 表单帮助文案
- 前端本地校验消息
- 常见 Web UI 错误

### 3.3 不翻译内容

以下内容不因语言切换而改变：

- 用户输入和表单原值
- 项目名称、客户名称、目标地址、授权范围
- skill、stage、agent、artifact 标识
- artifact 内容
- evidence 记录和原始输出
- finding 记录
- 生成的报告正文
- 命令输出、日志、stack trace
- 未知服务端错误

语言切换后，以上内容必须保持原样，不能被机器翻译、改写、截断或重新编码。

## 4. 常见错误本地化

常见错误类别在两种语言下均需有明确文案：

| 类别 | 行为 |
|---|---|
| 必填字段为空 | 提示必填字段名称 |
| 请求格式错误 | 提示需要 JSON 或有效表单数据 |
| CSRF token 缺失或无效 | 提示需要刷新 session 后重试 |
| 本地 session 不可用或过期 | 提示重新获取 session |
| 授权缺失、无效或过期 | 提示检查授权记录 |
| 目标不在授权范围 | 提示目标被拒绝，不执行 |
| 阶段或项目状态不允许操作 | 提示当前阶段或状态限制 |
| 高风险阶段缺少人工审批 | 提示需要人工审批引用 |
| artifact 非当前阶段必需、重复或路径越界 | 提示 artifact 校验失败 |
| evidence 引用无效 | 提示先创建有效 evidence |
| 报告生成失败 | 提示报告任务失败 |
| 本地服务或 job 不可用 | 提示检查本地服务 |

未知错误必须保留服务端原文。页面可以补充“未知错误”的分类说明，但不能替换、翻译或隐藏原始消息。

服务端在返回错误前仍必须执行既有敏感信息脱敏规则。这里的“原文”指脱敏后的服务端消息，不是未脱敏的 secret 或 credential。

## 5. 核心工作流

### 5.1 创建或选择项目

1. 打开 Dashboard。
2. 创建或选择授权项目。
3. 在 Project Overview 确认客户、target type、授权窗口和当前阶段。
4. 在 Scope 确认授权 hash、允许范围和排除范围。

项目名称、客户名称和目标数据不因界面语言变化。

### 5.2 检查范围

1. 打开 Scope。
2. 输入单个目标。
3. 执行 scope check。
4. 授权范围内目标返回允许；授权范围外目标必须被拒绝。

错误提示语言随界面语言变化，目标本身不被翻译。

### 5.3 执行阶段

1. 打开 Agent Run。
2. 选择阶段和 agent。
3. 首次本地验证建议使用 `manual` 或 `stub`。
4. 提交执行并轮询 job 状态。

`exploitation` 和 `post-exploitation` 必须填写人工审批引用。两种语言下缺失审批都必须失败。

### 5.4 提交 Artifact

1. 打开 Artifact。
2. 选择当前阶段的必需 artifact。
3. 提交内容。
4. 确认 artifact path、大小、SHA-256 和 evidence ID。

Artifact 内容不翻译、不覆盖、不因语言切换重写。

### 5.5 添加 Finding

1. 打开 Finding。
2. 绑定有效 evidence ID。
3. 填写风险、资产、标题、skill 和描述。
4. 提交并确认 finding 状态。

Finding 描述和报告正文保持用户原文。

### 5.6 生成报告

1. 打开 Report。
2. 生成或重新生成报告。
3. 下载 final report 和支撑文件。
4. 人工复核结论、证据引用、风险评级和修复建议。

报告不是正式交付物，直到有资质的人完成审核。

## 6. 安全边界

- 默认只绑定 `127.0.0.1`。
- 状态变更请求必须携带本地 session cookie 和 CSRF token。
- 不启用 CORS。
- 不支持远程访问、多用户或 TLS。
- 浏览器不能直接执行 raw shell 命令。
- 浏览器不能直接连接目标系统。
- 不在浏览器存储 API key 或 token。
- 语言切换不改变授权、scope、artifact、evidence、finding 或报告数据。
- 不调用远程翻译 API，不加载外部语言资源。
- 不把语言偏好写入浏览器持久化存储。
- 高风险阶段必须人工审批。
- artifact 和 evidence 保持 append-only。
- 策略或沙箱不可用时 fail closed。

## 7. 常见问题

### 7.1 为什么界面语言没有切换？

检查：

1. URL 是否包含 `?lang=en-US` 或 `?lang=zh-CN`。
2. `lang` 值是否拼写正确。
3. 是否刷新后仍保留原参数。
4. 是否使用 v0.5.2-alpha 或更新版本。

非法 `lang` 值回退到 `zh-CN`。

### 7.2 为什么项目数据仍是中文或英文？

这是预期行为。语言切换只影响界面文案，不翻译用户输入、项目数据、artifact、evidence、finding 和报告正文。

### 7.3 为什么错误信息仍是原始英文？

未知错误保留原文，避免误导和掩盖真实故障。只有明确的常见错误类别会被本地化。

### 7.4 语言切换会影响安全边界吗？

不会。`zh-CN` 和 `en-US` 只是显示状态，不影响授权、scope、CSRF、session、沙箱、人工审批或 append-only 约束。

## 8. Alpha 限制

- Web UI 仍为本机单用户。
- 无 TLS、远程访问、多用户认证和团队协作。
- 只提供界面级中英文切换，不提供报告翻译。
- 不提供机器翻译或自动语言检测。
- 不支持通过语言参数改变数据、路径或执行策略。
- 整改复测和策略查看仍需使用 CLI。
- 报告仍为 draft，需要人工审核。

## 9. 版本策略

每次对外交付的功能更新递增最后一位：

```text
v0.5.2-alpha → v0.5.3-alpha
```

Python package version 使用 `a1` 后缀：

```text
0.5.2a1 → 0.5.3a1
```

每次版本更新必须同步修改 `VERSION`、`pyproject.toml` 和 `src/kali_claw/__init__.py`。

## 10. 相关文档

- [QUICKSTART-v0.5.2-alpha.md](QUICKSTART-v0.5.2-alpha.md)
- [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md)
- [RELEASE-v0.5.2-alpha.md](releases/RELEASE-v0.5.2-alpha.md)
- [PRODUCT-POSITIONING.md](product/PRODUCT-POSITIONING.md)
- [PRODUCT-CONTRACT.md](product/PRODUCT-CONTRACT.md)
