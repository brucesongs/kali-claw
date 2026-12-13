"use strict";

(function () {
  const MESSAGES = {
  "zh-CN": {
    "s.kali-claw-web-workbench": "kali-claw Web 工作台",
    "s.language": "语言",
    "s.chinese": "中文",
    "s.english": "English",
    "s.kc": "KC",
    "s.full-cycle-penetration-testing-workbench": "全流程渗透测试工作台",
    "s.session-checking": "会话：检查中",
    "s.refresh": "刷新",
    "s.dashboard": "仪表板",
    "s.project-overview": "项目概览",
    "s.stage-board": "阶段看板",
    "s.scope": "授权范围",
    "s.evidence": "证据",
    "s.artifact": "产物",
    "s.finding": "发现",
    "s.report": "报告",
    "s.agent-run": "Agent 执行",
    "s.select-or-create-an-authorized-engagement-then-drive-the-workbench-from-a-single-place": "选择或创建已授权项目，然后在一个入口推进完整工作流。",
    "s.active-project": "当前项目",
    "s.projects": "项目数",
    "s.0": "0",
    "s.current-stage": "当前阶段",
    "s.empty": "—",
    "s.findings": "发现数",
    "s.create-project": "创建项目",
    "s.project-name": "项目名称 *",
    "s.client": "客户",
    "s.target-type": "目标类型 *",
    "s.web": "Web",
    "s.network": "网络",
    "s.cloud": "云",
    "s.mobile": "移动",
    "s.iot": "IoT",
    "s.internal": "内网",
    "s.wireless": "无线",
    "s.other": "其他",
    "s.emergency-contact": "应急联系人 *",
    "s.authorization-document-content": "授权文档内容 *",
    "s.window-start": "测试窗口开始 *",
    "s.window-end": "测试窗口结束 *",
    "s.authorized-scope-one-entry-per-line": "授权范围，每行一条 *",
    "s.prohibited-actions-one-per-line": "禁止动作，每行一条",
    "s.project-queue": "项目队列",
    "s.project": "项目",
    "s.stage": "阶段 *",
    "s.authorization": "授权",
    "s.no-project-selected": "未选择项目。",
    "s.authorization-workflow-state-and-next-required-action": "授权、工作流状态和下一步动作。",
    "s.no-project": "无项目",
    "s.select-a-project-from-dashboard": "请在仪表板选择项目。",
    "s.artifact-driven-stages-follow-ptes-and-the-djcp-assessment-flow": "产物驱动的阶段遵循 PTES 与等级保护测评流程。",
    "s.go-to-agent-run": "前往 Agent 执行",
    "s.every-target-must-pass-the-backend-scope-check-before-an-agent-run": "每个目标都必须先通过后端范围检查，才能启动 Agent。",
    "s.authorized-assets": "授权资产",
    "s.prohibited-actions": "禁止动作",
    "s.scope-check": "范围检查",
    "s.target": "目标 *",
    "s.check-target": "检查目标",
    "s.no-check-result": "暂无检查结果。",
    "s.append-only-execution-records-with-hashes-and-human-approval-references": "仅追加的执行记录，包含哈希与人工审批引用。",
    "s.id": "ID",
    "s.skill": "技能",
    "s.tool": "工具",
    "s.judgement": "判断",
    "s.sha-256": "SHA-256",
    "s.no-evidence": "暂无证据",
    "s.submit-a-required-artifact-through-the-broker-not-by-writing-project-files-directly": "通过 broker 提交必需产物，不要直接写项目文件。",
    "s.destination": "目标路径 *",
    "s.artifact-content": "产物内容 *",
    "s.human-approval-reference": "人工审批引用 *",
    "s.required-for-exploitation-and-post-exploitation": "exploitation 与 post-exploitation 阶段必填。",
    "s.submit-artifact": "提交产物",
    "s.no-artifact-submission": "暂无产物提交。",
    "s.maintain-a-finding-registry-that-can-be-traced-to-evidence": "维护可追溯到证据的发现登记表。",
    "s.create-finding": "创建发现",
    "s.title": "标题",
    "s.severity": "严重性",
    "s.critical": "严重",
    "s.high": "高",
    "s.medium": "中",
    "s.low": "低",
    "s.informational": "提示",
    "s.affected-target": "受影响目标 *",
    "s.evidence-id": "证据 ID",
    "s.description": "描述 *",
    "s.remediation": "修复建议 *",
    "s.finding-registry": "发现登记表",
    "s.no-findings": "暂无发现",
    "s.generate-and-inspect-the-final-report-markdown-is-rendered-only-after-html-escaping": "生成并检查最终报告。Markdown 会先做 HTML 转义再渲染。",
    "s.generate-report": "生成报告",
    "s.not-generated": "未生成",
    "s.no-report-generated": "暂未生成报告。",
    "s.start-a-stage-run-then-follow-the-backend-job-until-it-completes": "启动阶段任务，并持续跟踪后端 job 直到完成。",
    "s.new-run": "新建执行",
    "s.agent": "Agent *",
    "s.stub": "stub",
    "s.claude-code": "claude-code",
    "s.manual": "manual",
    "s.timeout-seconds": "超时秒数",
    "s.start-agent-run": "启动 Agent",
    "s.job-status": "Job 状态",
    "s.no-active-job": "暂无活动任务。",
    "s.kali-claw-v0-5-1-alpha": "kali-claw v0.5.1-alpha",
    "s.local-workbench-authorization-and-scope-are-enforced-by-the-backend": "本地工作台 · 授权与范围由后端强制执行",
    "s.workbench-pages": "工作台页面",
    "s.paste-the-signed-authorization-document-text": "粘贴已签署的授权文档文本",
    "s.example-com-https-app-example-com": "example.com\nhttps://app.example.com",
    "s.no-destructive-changes": "禁止破坏性变更",
    "s.authorization-ticket-reviewer-timestamp": "授权工单 / 审核人 / 时间",
    "s.ev-0001": "EV-0001",
    "s.recommended-by-backend": "由后端推荐",
    "d.stage.project-scope": "项目范围",
    "d.stage.recon": "信息收集",
    "d.stage.asset-mapping": "资产映射",
    "d.stage.threat-model": "威胁建模",
    "d.stage.vuln-analysis": "漏洞分析",
    "d.stage.vuln-verification": "漏洞验证",
    "d.stage.exploitation": "漏洞利用",
    "d.stage.post-exploitation": "后渗透",
    "d.stage.evidence-reporting": "证据与报告",
    "d.stage.remediation-retest": "整改复测",
    "d.sessionReady": "会话：就绪",
    "d.sessionUnavailable": "会话：不可用",
    "d.csrfMissing": "会话接口未返回 CSRF token",
    "d.noProjects": "暂无项目",
    "d.noProject": "无项目",
    "d.selectProject": "请在仪表板选择项目。",
    "d.projectId": "项目 ID",
    "d.client": "客户",
    "d.currentStage": "当前阶段",
    "d.authorization": "授权",
    "d.evidenceRecords": "证据记录",
    "d.findings": "发现",
    "d.reportReady": "报告已就绪",
    "d.updatedAt": "更新时间",
    "d.yes": "是",
    "d.no": "否",
    "d.nextAction": "下一步动作",
    "d.noNextAction": "暂无下一步动作。",
    "d.missingArtifacts": "缺失产物",
    "d.none": "无",
    "d.unknown": "unknown",
    "d.complete": "complete",
    "d.projectBlocked": "项目已被阻断。",
    "d.noProjectSelected": "未选择项目。",
    "d.stageComplete": "已完成",
    "d.currentApprovalRequired": "当前 · 需审批",
    "d.current": "当前",
    "d.generated": "已生成",
    "d.pending": "待完成",
    "d.noAuthorizedAssets": "项目详情中没有授权资产。",
    "d.noProhibitedActions": "项目详情中没有禁止动作。",
    "d.noEvidenceRecords": "暂无证据记录",
    "d.noFindings": "暂无发现",
    "d.invalidTimes": "开始和结束时间必须是有效时间。",
    "d.windowOrder": "测试窗口结束时间必须晚于开始时间。",
    "d.projectCreated": "项目已创建。",
    "d.projectCreatedWith": "项目已创建：{id}",
    "d.findingCreated": "发现已创建。",
    "d.agentRunCompleted": "Agent 执行已完成。",
    "d.agentRunAccepted": "Agent 执行已提交。",
    "d.pass": "通过",
    "d.rejected": "拒绝",
    "d.highRiskApprovalRequired": "拒绝 · exploitation 与 post-exploitation 阶段必须提供人工审批引用。",
    "d.job": "Job：{id}",
    "d.status": "状态：{value}",
    "d.stageValue": "阶段：{value}",
    "d.agentValue": "Agent：{value}",
    "d.resultValue": "结果：{value}",
    "d.errorValue": "错误：{value}",
    "d.jobPollingFailed": "Job 轮询失败 · {message}",
    "d.generating": "生成中",
    "d.requestingReport": "正在请求报告...",
    "d.jobRunning": "Job 运行中",
    "d.jobValue": "Job：{id}",
    "d.reportJobRunning": "报告任务运行中。请在 Agent 执行页查看完成状态。",
    "d.reportGenerated": "已生成",
    "d.reportFailed": "失败",
    "d.requestFailed": "请求失败：{status} {reason}",
    "errors.invalidJson": "请求体不是有效 JSON",
    "errors.bodyTooLarge": "请求体为空或超过大小限制",
    "errors.invalidContentType": "Content-Type 必须为 application/json",
    "errors.unknownEndpoint": "未知接口",
    "errors.projectNotFound": "项目不存在：{id}",
    "errors.jobNotFound": "Job 不存在：{id}",
    "errors.invalidProjectId": "无效的 project_id",
    "errors.projectAmbiguous": "project_id 存在歧义：{id}",
    "errors.unknownAgent": "未知 Agent：{name}",
    "errors.tooManyJobs": "活动 Agent 任务过多",
    "errors.timeoutRange": "timeout_seconds 必须是 1 到 86400 之间的整数",
    "errors.loopbackOnly": "Web 工作台只能绑定 loopback 地址",
    "errors.scanLimit": "超出 Web 工作台项目扫描上限",
    "errors.invalidOutput": "output 必须是非空的项目相对路径",
    "errors.outputInsideRoot": "output 必须保持在 Web 工作台根目录内",
    "errors.outputExists": "output 路径已存在且不是目录",
    "errors.serverNotStarted": "Web 工作台服务未启动",
    "errors.fieldRequired": "{field} 为必填项",
    "errors.fieldObject": "{field} 必须是 JSON object",
    "errors.fieldString": "{field} 必须是字符串",
    "errors.fieldStringArray": "{field} 必须是字符串数组",
    "errors.fieldNonempty": "{field} 必填且不能为空",
    "errors.invalidContentLength": "Content-Length 无效",
    "errors.localOperationFailed": "本地工作台操作失败",
    "errors.humanApprovalRequired": "exploitation 与 post-exploitation 必须提供人工审批",
    "errors.projectNameRequired": "项目名称为必填项",
    "errors.clientRequired": "客户为必填项",
    "errors.emergencyContactRequired": "应急联系人为必填项",
    "errors.endTimeOrder": "end_time 必须晚于 start_time",
    "errors.scopeRequired": "至少需要一条授权范围记录",
    "errors.scopeString": "每条授权范围记录必须是字符串",
    "errors.scopeFile": "scope 文件必须包含 JSON 数组，或包含 scope 数组的对象",
    "errors.targetEmpty": "目标不能为空",
    "errors.targetOutsideScope": "目标超出授权范围：{target}",
    "errors.assetOutsideScope": "发现资产超出授权范围：{asset}",
    "errors.artifactContentEmpty": "产物内容不能为空",
    "errors.evidenceIndexMissing": "缺少证据索引；请先添加证据再创建发现",
    "errors.evidenceIdRequired": "至少需要提供一个证据 ID",
    "errors.findingTitleRequired": "发现标题为必填项",
    "errors.findingSkillRequired": "发现技能为必填项",
    "errors.findingAssetRequired": "发现资产为必填项"
  },
  "en-US": {
    "s.kali-claw-web-workbench": "kali-claw Web Workbench",
    "s.language": "Language",
    "s.chinese": "中文",
    "s.english": "English",
    "s.kc": "KC",
    "s.full-cycle-penetration-testing-workbench": "Full-cycle penetration testing workbench",
    "s.session-checking": "Session: checking",
    "s.refresh": "Refresh",
    "s.dashboard": "Dashboard",
    "s.project-overview": "Project Overview",
    "s.stage-board": "Stage Board",
    "s.scope": "Scope",
    "s.evidence": "Evidence",
    "s.artifact": "Artifact",
    "s.finding": "Finding",
    "s.report": "Report",
    "s.agent-run": "Agent Run",
    "s.select-or-create-an-authorized-engagement-then-drive-the-workbench-from-a-single-place": "Select or create an authorized engagement, then drive the workbench from a single place.",
    "s.active-project": "Active project",
    "s.projects": "Projects",
    "s.0": "0",
    "s.current-stage": "Current stage",
    "s.empty": "—",
    "s.findings": "Findings",
    "s.create-project": "Create project",
    "s.project-name": "Project name *",
    "s.client": "Client",
    "s.target-type": "Target type *",
    "s.web": "web",
    "s.network": "network",
    "s.cloud": "cloud",
    "s.mobile": "mobile",
    "s.iot": "iot",
    "s.internal": "internal",
    "s.wireless": "wireless",
    "s.other": "other",
    "s.emergency-contact": "Emergency contact *",
    "s.authorization-document-content": "Authorization document content *",
    "s.window-start": "Window start *",
    "s.window-end": "Window end *",
    "s.authorized-scope-one-entry-per-line": "Authorized scope, one entry per line *",
    "s.prohibited-actions-one-per-line": "Prohibited actions, one per line",
    "s.project-queue": "Project queue",
    "s.project": "Project",
    "s.stage": "Stage *",
    "s.authorization": "Authorization",
    "s.no-project-selected": "No project selected.",
    "s.authorization-workflow-state-and-next-required-action": "Authorization, workflow state, and next required action.",
    "s.no-project": "No project",
    "s.select-a-project-from-dashboard": "Select a project from Dashboard.",
    "s.artifact-driven-stages-follow-ptes-and-the-djcp-assessment-flow": "Artifact-driven stages follow PTES and the DJCP assessment flow.",
    "s.go-to-agent-run": "Go to Agent Run",
    "s.every-target-must-pass-the-backend-scope-check-before-an-agent-run": "Every target must pass the backend scope check before an agent run.",
    "s.authorized-assets": "Authorized assets",
    "s.prohibited-actions": "Prohibited actions",
    "s.scope-check": "Scope check",
    "s.target": "Target *",
    "s.check-target": "Check target",
    "s.no-check-result": "No check result.",
    "s.append-only-execution-records-with-hashes-and-human-approval-references": "Append-only execution records with hashes and human approval references.",
    "s.id": "ID",
    "s.skill": "Skill",
    "s.tool": "Tool",
    "s.judgement": "Judgement",
    "s.sha-256": "SHA-256",
    "s.no-evidence": "No evidence",
    "s.submit-a-required-artifact-through-the-broker-not-by-writing-project-files-directly": "Submit a required artifact through the broker, not by writing project files directly.",
    "s.destination": "Destination *",
    "s.artifact-content": "Artifact content *",
    "s.human-approval-reference": "Human approval reference *",
    "s.required-for-exploitation-and-post-exploitation": "Required for exploitation and post-exploitation.",
    "s.submit-artifact": "Submit artifact",
    "s.no-artifact-submission": "No artifact submission.",
    "s.maintain-a-finding-registry-that-can-be-traced-to-evidence": "Maintain a finding registry that can be traced to evidence.",
    "s.create-finding": "Create finding",
    "s.title": "Title",
    "s.severity": "Severity",
    "s.critical": "critical",
    "s.high": "high",
    "s.medium": "medium",
    "s.low": "low",
    "s.informational": "informational",
    "s.affected-target": "Affected target *",
    "s.evidence-id": "Evidence ID",
    "s.description": "Description *",
    "s.remediation": "Remediation *",
    "s.finding-registry": "Finding registry",
    "s.no-findings": "No findings",
    "s.generate-and-inspect-the-final-report-markdown-is-rendered-only-after-html-escaping": "Generate and inspect the final report. Markdown is rendered only after HTML escaping.",
    "s.generate-report": "Generate report",
    "s.not-generated": "Not generated",
    "s.no-report-generated": "No report generated.",
    "s.start-a-stage-run-then-follow-the-backend-job-until-it-completes": "Start a stage run, then follow the backend job until it completes.",
    "s.new-run": "New run",
    "s.agent": "Agent *",
    "s.stub": "stub",
    "s.claude-code": "claude-code",
    "s.manual": "manual",
    "s.timeout-seconds": "Timeout seconds",
    "s.start-agent-run": "Start agent run",
    "s.job-status": "Job status",
    "s.no-active-job": "No active job.",
    "s.kali-claw-v0-5-1-alpha": "kali-claw v0.5.1-alpha",
    "s.local-workbench-authorization-and-scope-are-enforced-by-the-backend": "Local workbench · authorization and scope are enforced by the backend",
    "s.workbench-pages": "Workbench pages",
    "s.paste-the-signed-authorization-document-text": "Paste the signed authorization document text",
    "s.example-com-https-app-example-com": "example.com\nhttps://app.example.com",
    "s.no-destructive-changes": "No destructive changes",
    "s.authorization-ticket-reviewer-timestamp": "Authorization ticket / reviewer / timestamp",
    "s.ev-0001": "EV-0001",
    "s.recommended-by-backend": "Recommended by backend",
    "d.stage.project-scope": "Project scope",
    "d.stage.recon": "Recon",
    "d.stage.asset-mapping": "Asset mapping",
    "d.stage.threat-model": "Threat model",
    "d.stage.vuln-analysis": "Vulnerability analysis",
    "d.stage.vuln-verification": "Vulnerability verification",
    "d.stage.exploitation": "Exploitation",
    "d.stage.post-exploitation": "Post exploitation",
    "d.stage.evidence-reporting": "Evidence reporting",
    "d.stage.remediation-retest": "Remediation retest",
    "d.sessionReady": "Session: ready",
    "d.sessionUnavailable": "Session: unavailable",
    "d.csrfMissing": "Session endpoint did not return a CSRF token",
    "d.noProjects": "No projects",
    "d.noProject": "No project",
    "d.selectProject": "Select a project from Dashboard.",
    "d.projectId": "Project ID",
    "d.client": "Client",
    "d.currentStage": "Current stage",
    "d.authorization": "Authorization",
    "d.evidenceRecords": "Evidence records",
    "d.findings": "Findings",
    "d.reportReady": "Report ready",
    "d.updatedAt": "Updated at",
    "d.yes": "Yes",
    "d.no": "No",
    "d.nextAction": "Next action",
    "d.noNextAction": "No next action provided.",
    "d.missingArtifacts": "Missing artifacts",
    "d.none": "None",
    "d.unknown": "unknown",
    "d.complete": "complete",
    "d.projectBlocked": "Project is blocked.",
    "d.noProjectSelected": "No project selected.",
    "d.stageComplete": "Complete",
    "d.currentApprovalRequired": "Current · approval required",
    "d.current": "Current",
    "d.generated": "Generated",
    "d.pending": "Pending",
    "d.noAuthorizedAssets": "No authorized assets in project detail.",
    "d.noProhibitedActions": "No prohibited actions in project detail.",
    "d.noEvidenceRecords": "No evidence records",
    "d.noFindings": "No findings",
    "d.invalidTimes": "Start and end times must be valid datetimes.",
    "d.windowOrder": "Window end must be later than window start.",
    "d.projectCreated": "Project created.",
    "d.projectCreatedWith": "Project created: {id}",
    "d.findingCreated": "Finding created.",
    "d.agentRunCompleted": "Agent run completed.",
    "d.agentRunAccepted": "Agent run accepted.",
    "d.pass": "PASS",
    "d.rejected": "REJECTED",
    "d.highRiskApprovalRequired": "REJECTED · Human approval reference is required for exploitation and post-exploitation.",
    "d.job": "Job: {id}",
    "d.status": "Status: {value}",
    "d.stageValue": "Stage: {value}",
    "d.agentValue": "Agent: {value}",
    "d.resultValue": "Result: {value}",
    "d.errorValue": "Error: {value}",
    "d.jobPollingFailed": "Job polling failed · {message}",
    "d.generating": "Generating",
    "d.requestingReport": "Requesting report...",
    "d.jobRunning": "Job running",
    "d.jobValue": "Job: {id}",
    "d.reportJobRunning": "Report job is running. Check Agent Run for completion.",
    "d.reportGenerated": "Generated",
    "d.reportFailed": "Failed",
    "d.requestFailed": "Request failed: {status} {reason}",
    "errors.invalidJson": "request body is not valid JSON",
    "errors.bodyTooLarge": "request body is empty or too large",
    "errors.invalidContentType": "Content-Type must be application/json",
    "errors.unknownEndpoint": "unknown endpoint",
    "errors.projectNotFound": "project not found: {id}",
    "errors.jobNotFound": "job not found: {id}",
    "errors.invalidProjectId": "invalid project_id",
    "errors.projectAmbiguous": "project_id is ambiguous: {id}",
    "errors.unknownAgent": "unknown agent: {name}",
    "errors.tooManyJobs": "too many active agent jobs",
    "errors.timeoutRange": "timeout_seconds must be an integer between 1 and 86400",
    "errors.loopbackOnly": "Web workbench may only bind to a loopback host",
    "errors.scanLimit": "Web workbench project scan limit exceeded",
    "errors.invalidOutput": "output must be a non-empty project-relative path",
    "errors.outputInsideRoot": "output must remain inside the Web workbench root",
    "errors.outputExists": "output path exists and is not a directory",
    "errors.serverNotStarted": "Web workbench server is not started",
    "errors.fieldRequired": "{field} is required",
    "errors.fieldObject": "{field} must be a JSON object",
    "errors.fieldString": "{field} must be a string",
    "errors.fieldStringArray": "{field} must be an array of strings",
    "errors.fieldNonempty": "{field} is required and cannot be empty",
    "errors.invalidContentLength": "invalid Content-Length",
    "errors.localOperationFailed": "local workbench operation failed",
    "errors.humanApprovalRequired": "human approval is required for exploitation and post-exploitation",
    "errors.projectNameRequired": "project name is required",
    "errors.clientRequired": "client is required",
    "errors.emergencyContactRequired": "emergency contact is required",
    "errors.endTimeOrder": "end_time must be later than start_time",
    "errors.scopeRequired": "at least one authorized scope entry is required",
    "errors.scopeString": "every scope entry must be a string",
    "errors.scopeFile": "scope file must contain a JSON array or an object with a scope array",
    "errors.targetEmpty": "target cannot be empty",
    "errors.targetOutsideScope": "target is outside the authorized scope: {target}",
    "errors.assetOutsideScope": "finding asset is outside the authorized scope: {asset}",
    "errors.artifactContentEmpty": "artifact content cannot be empty",
    "errors.evidenceIndexMissing": "evidence index is missing; add evidence before creating findings",
    "errors.evidenceIdRequired": "at least one evidence ID is required",
    "errors.findingTitleRequired": "finding title is required",
    "errors.findingSkillRequired": "finding skill is required",
    "errors.findingAssetRequired": "finding asset is required"
  }
};
  const SUPPORTED_LANGUAGES = ["zh-CN", "en-US"];
  const DEFAULT_LANGUAGE = "zh-CN";
  let currentLanguage = detectLanguage();

  function normalizeLanguage(value) {
    if (typeof value !== "string") return "";
    const normalized = value.trim().toLowerCase();
    if (!normalized) return "";
    if (normalized === "zh" || normalized.startsWith("zh-")) return "zh-CN";
    if (normalized === "en" || normalized.startsWith("en-")) return "en-US";
    return "";
  }

  function queryLanguage() {
    const params = new URLSearchParams(window.location.search);
    return normalizeLanguage(params.get("lang"));
  }

  function browserLanguage() {
    const candidates = [
      ...(Array.isArray(window.navigator && window.navigator.languages) ? window.navigator.languages : []),
      window.navigator && window.navigator.language,
    ];
    for (const candidate of candidates) {
      const language = normalizeLanguage(candidate);
      if (language) return language;
    }
    return DEFAULT_LANGUAGE;
  }

  function detectLanguage() {
    return queryLanguage() || browserLanguage();
  }

  function interpolate(template, params) {
    if (!params) return template;
    return template.replace(/\{([a-zA-Z][a-zA-Z0-9_]*)\}/g, (match, name) => (
      Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match
    ));
  }

  function t(key, params) {
    const dictionary = MESSAGES[currentLanguage] || MESSAGES[DEFAULT_LANGUAGE];
    const template = dictionary[key] || (MESSAGES[DEFAULT_LANGUAGE] && MESSAGES[DEFAULT_LANGUAGE][key]);
    if (typeof template !== "string") return key;
    return interpolate(template, params);
  }

  function applyTranslations(root = document) {
    for (const element of root.querySelectorAll("[data-i18n]")) {
      if (element.dataset.i18nOnce === "true" && element.dataset.i18nApplied === "true") continue;
      element.textContent = t(element.dataset.i18n);
      element.dataset.i18nApplied = "true";
    }
    for (const element of root.querySelectorAll("[data-i18n-placeholder]")) {
      element.placeholder = t(element.dataset.i18nPlaceholder);
    }
    for (const element of root.querySelectorAll("[data-i18n-aria-label]")) {
      element.setAttribute("aria-label", t(element.dataset.i18nAriaLabel));
    }
    const title = document.querySelector("title[data-i18n-title]");
    if (title) document.title = t(title.dataset.i18nTitle);
    for (const element of document.querySelectorAll("[data-language]")) {
      element.classList.toggle("is-active", element.dataset.language === currentLanguage);
      element.setAttribute("aria-pressed", element.dataset.language === currentLanguage ? "true" : "false");
    }
    document.documentElement.lang = currentLanguage;
  }

  function updateLanguageUrl(language) {
    if (!window.history || !window.history.replaceState) return;
    const url = new URL(window.location.href);
    url.searchParams.set("lang", language);
    window.history.replaceState(null, "", url);
  }

  function setLanguage(language, options = {}) {
    const nextLanguage = normalizeLanguage(language) || DEFAULT_LANGUAGE;
    const changed = nextLanguage !== currentLanguage;
    currentLanguage = nextLanguage;
    if (options.updateUrl !== false) updateLanguageUrl(currentLanguage);
    applyTranslations();
    if (changed || options.dispatch !== false) {
      document.dispatchEvent(new CustomEvent("kali-claw:i18n-updated"));
    }
    return currentLanguage;
  }

  function backendError(value) {
    if (typeof value !== "string" || !value.trim()) return value;
    const exact = {
      "request body is not valid JSON": "errors.invalidJson",
      "request body is empty or too large": "errors.bodyTooLarge",
      "Content-Type must be application/json": "errors.invalidContentType",
      "unknown endpoint": "errors.unknownEndpoint",
      "invalid project_id": "errors.invalidProjectId",
      "too many active agent jobs": "errors.tooManyJobs",
      "timeout_seconds must be an integer between 1 and 86400": "errors.timeoutRange",
      "Web workbench may only bind to a loopback host": "errors.loopbackOnly",
      "Web workbench project scan limit exceeded": "errors.scanLimit",
      "output must be a non-empty project-relative path": "errors.invalidOutput",
      "output must remain inside the Web workbench root": "errors.outputInsideRoot",
      "output path exists and is not a directory": "errors.outputExists",
      "Web workbench server is not started": "errors.serverNotStarted",
      "invalid Content-Length": "errors.invalidContentLength",
      "local workbench operation failed": "errors.localOperationFailed",
      "human approval is required for exploitation and post-exploitation": "errors.humanApprovalRequired",
      "project name is required": "errors.projectNameRequired",
      "client is required": "errors.clientRequired",
      "emergency contact is required": "errors.emergencyContactRequired",
      "end_time must be later than start_time": "errors.endTimeOrder",
      "at least one authorized scope entry is required": "errors.scopeRequired",
      "every scope entry must be a string": "errors.scopeString",
      "scope file must contain a JSON array or an object with a scope array": "errors.scopeFile",
      "target cannot be empty": "errors.targetEmpty",
      "artifact content cannot be empty": "errors.artifactContentEmpty",
      "evidence index is missing; add evidence before creating findings": "errors.evidenceIndexMissing",
      "at least one evidence ID is required": "errors.evidenceIdRequired",
      "finding title is required": "errors.findingTitleRequired",
      "finding skill is required": "errors.findingSkillRequired",
      "finding asset is required": "errors.findingAssetRequired",
    };
    if (Object.prototype.hasOwnProperty.call(exact, value)) return t(exact[value]);
    let match = value.match(/^project not found: (.+)$/);
    if (match) return t("errors.projectNotFound", { id: match[1] });
    match = value.match(/^job not found: (.+)$/);
    if (match) return t("errors.jobNotFound", { id: match[1] });
    match = value.match(/^project_id is ambiguous: (.+)$/);
    if (match) return t("errors.projectAmbiguous", { id: match[1] });
    match = value.match(/^unknown agent: (.+)$/);
    if (match) return t("errors.unknownAgent", { name: match[1] });
    match = value.match(/^target is outside the authorized scope: (.+)$/);
    if (match) return t("errors.targetOutsideScope", { target: match[1] });
    match = value.match(/^finding asset is outside the authorized scope: (.+)$/);
    if (match) return t("errors.assetOutsideScope", { asset: match[1] });
    match = value.match(/^(.+) is required and cannot be empty$/);
    if (match) return t("errors.fieldNonempty", { field: match[1] });
    match = value.match(/^(.+) must be a JSON object$/);
    if (match) return t("errors.fieldObject", { field: match[1] });
    match = value.match(/^(.+) must be an array of strings$/);
    if (match) return t("errors.fieldStringArray", { field: match[1] });
    match = value.match(/^(.+) must be a string$/);
    if (match) return t("errors.fieldString", { field: match[1] });
    match = value.match(/^(.+) is required$/);
    if (match) return t("errors.fieldRequired", { field: match[1] });
    return value;
  }

  function wireLanguageSwitch() {
    for (const button of document.querySelectorAll("[data-language]")) {
      button.addEventListener("click", () => {
        setLanguage(button.dataset.language);
      });
    }
  }

  window.KaliClawI18n = {
    get language() {
      return currentLanguage;
    },
    supportedLanguages: SUPPORTED_LANGUAGES,
    t,
    detectLanguage,
    setLanguage,
    applyTranslations,
    backendError,
  };

  wireLanguageSwitch();
  setLanguage(currentLanguage, { updateUrl: false, dispatch: false });
})();

