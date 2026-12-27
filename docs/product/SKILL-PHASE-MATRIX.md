# kali-claw SKILL-Phase 矩阵

> 生成日期：2026-12-27 | SKILL 总数：148 | 国际框架：PTES | 国内框架：等级保护测评
> 数据源：`docs/SKILL_INDEX.json`。本文件由 `scripts/build_product_skill_matrix.py` 生成，请勿手工编辑。

## 1. 结论

- **148/148** 个 SKILL 已完成产品阶段归属，没有孤立 SKILL。
- PTES **7/7** 个阶段均有技能支撑。
- 等级保护测评 **5/5** 个流程阶段均有技能支撑。
- CyberGym / PoC 复现能力归属 `vuln-verification`，是全流程中的一个模块。
- 当前缺口不是 SKILL 数量，而是工作台、状态机、证据中心和报告生成器。

## 2. 阶段覆盖

### 产品阶段

| 阶段 | SKILL 数 |
|---|---:|
| 资产测绘 | 85 |
| 证据与报告 | 27 |
| 利用验证 | 99 |
| 后渗透与影响验证 | 39 |
| 项目与授权 | 6 |
| 信息收集 | 31 |
| 整改与复测 | 8 |
| 威胁建模 | 8 |
| 漏洞分析 | 93 |
| 漏洞验证 | 83 |
| 流程支撑 | 9 |

### PTES 阶段

| 阶段 | SKILL 数 |
|---|---:|
| Exploitation | 108 |
| Intelligence Gathering | 100 |
| Post Exploitation | 48 |
| Pre-engagement Interactions | 15 |
| Reporting | 37 |
| Threat Modeling | 17 |
| Vulnerability Analysis | 107 |

### 等级保护测评流程

| 阶段 | SKILL 数 |
|---|---:|
| 分析与报告编制 | 36 |
| 现场测评 | 137 |
| 方案编制 | 23 |
| 测评准备 | 15 |
| 整改复测 | 17 |

### 执行角色

| 阶段 | SKILL 数 |
|---|---:|
| discovery | 11 |
| impact-validation | 33 |
| orchestration | 9 |
| reporting | 12 |
| verification | 83 |

## 3. 工作台工程缺口

以下缺口不是 SKILL 缺口，而是产品工程缺口：

- project workspace and persistent state machine
- authorization enforcement and high-risk operation approval
- unified evidence center with artifact hashes
- standard report generator
- DJCP object/control/evidence mapping
- stage runner that can invoke skills and preserve raw outputs

## 4. SKILL 明细

| SKILL | 域 | 产品阶段 | PTES | 等保测评 | 角色 | 主产物 | 人工确认 |
|---|---|---|---|---|---|---|---|
| 5g-6g-telecom-attack-advanced | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| 5g-telecom-attack | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ad-cs-abuse | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| ad-ldap-attack | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| agent-memory-context-poisoning | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| agentic-attack-forensics | forensics | post-exploitation, evidence-reporting | post-exploitation, reporting | field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| agentic-identity-trust-abuse | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| agentic-offensive-framework-detection | defense-detection | evidence-reporting, remediation-retest | reporting | analysis-reporting, remediation-retest | reporting | `report-section.md` | 否 |
| agentic-pentest | ai-security | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| ai-agent-framework-attack | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ai-agent-security | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ai-agent-supply-chain-attack | supply-chain-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ai-fuzzing | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ai-safety-redteam-advanced | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ai-security | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| anti-forensics | forensics | post-exploitation, evidence-reporting | post-exploitation, reporting | field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| api-auth-signing-bypass | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| api-security | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| article-writing | research-meta | evidence-reporting | reporting | analysis-reporting | reporting | `report-section.md` | 否 |
| automotive-vehicle-security | mobility-vehicle | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| autonomous-loops | agent-meta | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| av-edr-evasion | post-exploit-evasion | post-exploitation | post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| binary-reverse | exploit-development | vuln-analysis, vuln-verification, exploitation, post-exploitation | vulnerability-analysis, exploitation, post-exploitation | field-assessment | verification | `verification-result.json` | 是 |
| blockchain-l2-attack | fintech-blockchain | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| blockchain-web3 | fintech-blockchain | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| bluetooth-rfid-nfc | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| browser-qa | assessment-workflow | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| chronicle | research-meta | evidence-reporting | reporting | analysis-reporting | reporting | `report-section.md` | 否 |
| ci-cd-supply-chain-attack | supply-chain-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| cloud-identity-attack | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| cloud-native-vuln-research | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| cloud-security | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| cms-framework-attack | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| codebase-onboarding | research-meta | recon, asset-mapping, evidence-reporting | intelligence-gathering, reporting | field-assessment, analysis-reporting | reporting | `report-section.md` | 否 |
| command-injection-advanced | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| concurrency-exploitation | exploit-development | vuln-verification, exploitation, post-exploitation | vulnerability-analysis, exploitation, post-exploitation | field-assessment | verification | `verification-result.json` | 是 |
| confidential-computing-attack | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| container-security | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| continuous-learning | agent-meta | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| council | agent-meta | threat-model, evidence-reporting | threat-modeling, reporting | plan-development, analysis-reporting | reporting | `report-section.md` | 否 |
| cps-attack | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| crypto-attacks | crypto-attack | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| cspm-casb-attack | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| darkweb-intel | osint-recon | recon, asset-mapping, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| data-exfiltration-attack | data-attack | exploitation, post-exploitation | exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| data-loss-prevention-bypass | data-attack | exploitation, post-exploitation | exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| data-platform-attack | data-attack | exploitation, post-exploitation | exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| data-scraper-agent | research-meta | recon, asset-mapping | intelligence-gathering | field-assessment | discovery | `asset-inventory.json` | 否 |
| database-attack | data-attack | exploitation, post-exploitation | exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| deception-honeypot | defense-detection | evidence-reporting, remediation-retest | reporting | analysis-reporting, remediation-retest | reporting | `report-section.md` | 否 |
| deep-research | research-meta | recon, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| detection-engineering | defense-detection | evidence-reporting, remediation-retest | reporting | analysis-reporting, remediation-retest | reporting | `report-section.md` | 否 |
| digital-forensics | forensics | post-exploitation, evidence-reporting | post-exploitation, reporting | field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| dns-attacks | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| docker-patterns | assessment-workflow | asset-mapping, vuln-analysis, vuln-verification, evidence-reporting | intelligence-gathering, vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| edge-computing-attack | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| edge-computing-security | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| email-protocol-attack | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| email-security-deep | red-team-ops | project-scope, recon, exploitation, post-exploitation, evidence-reporting | pre-engagement, intelligence-gathering, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| embedded-rtos-security | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| engagement-manager | assessment-workflow | project-scope, evidence-reporting, remediation-retest | pre-engagement, reporting | preparation, plan-development, analysis-reporting, remediation-retest | reporting | `report-section.md` | 是 |
| eu-ai-act-compliance-redteam | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| exa-search | research-meta | recon | intelligence-gathering | field-assessment | discovery | `asset-inventory.json` | 否 |
| exploit-development | exploit-development | vuln-verification, exploitation, post-exploitation | vulnerability-analysis, exploitation, post-exploitation | field-assessment | verification | `verification-result.json` | 是 |
| file-inclusion | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| firmware-reverse | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| game-anticheat-bypass | post-exploit-evasion | post-exploitation | post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| gitops-security | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| hardware-security | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| hardware-side-channel-advanced | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| hf-vhf-radio-attack | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| hsm-attack | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| hypervisor-introspection | platform-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| ics-fieldbus-attack | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| identity-provider-attack | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| insecure-design | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| inter-agent-protocol-abuse | agent-security | asset-mapping, vuln-analysis, vuln-verification, evidence-reporting | intelligence-gathering, vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| iot-pentest | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| knowledge-ops | research-meta | evidence-reporting | reporting | analysis-reporting | reporting | `report-section.md` | 否 |
| kubernetes-attack | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| llm-red-team | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| llmjacking-ai-asset-abuse | ai-security | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| logging-monitoring | defense-detection | evidence-reporting, remediation-retest | reporting | analysis-reporting, remediation-retest | reporting | `report-section.md` | 否 |
| macos-security | platform-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| mainframe-security | platform-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| malware-analysis-advanced | exploit-development | vuln-verification, exploitation, post-exploitation | vulnerability-analysis, exploitation, post-exploitation | field-assessment | verification | `verification-result.json` | 是 |
| mcp-plugin-integrity-audit | agent-security | asset-mapping, vuln-analysis, vuln-verification, evidence-reporting | intelligence-gathering, vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| mcp-server-patterns | agent-meta | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| mobile-app-instrumentation | mobility-vehicle | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| mobile-security | mobility-vehicle | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| multi-agent-collaboration | agent-meta | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| multi-agent-runtime-engineering | agent-meta | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| network-pentest | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| network-sniffing-mitm | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| network-tunneling-proxy | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| open-banking-attack | fintech-blockchain | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| osint | osint-recon | recon, asset-mapping, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| pam-privilege-attack | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| password-attack | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| patch-to-poc-pipeline | exploit-development | vuln-verification, exploitation, post-exploitation | vulnerability-analysis, exploitation, post-exploitation | field-assessment | verification | `verification-result.json` | 是 |
| payload-generation | post-exploit-evasion | post-exploitation | post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| payment-security | fintech-blockchain | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| pentest-reporting | assessment-workflow | evidence-reporting, remediation-retest | reporting | analysis-reporting, remediation-retest | reporting | `report-section.md` | 否 |
| physical-security-testing | red-team-ops | project-scope, recon, exploitation, post-exploitation, evidence-reporting | pre-engagement, intelligence-gathering, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| post-exploitation | post-exploit-evasion | post-exploitation | post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| post-quantum-migration-attack | crypto-attack | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| pqc-implementation-attack | crypto-attack | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| privilege-escalation | post-exploit-evasion | post-exploitation | post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| protocol-state-exploitation | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| quantum-crypto-attack | crypto-attack | vuln-analysis, vuln-verification, exploitation | vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| recon-osint | osint-recon | recon, asset-mapping, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| red-team-infrastructure | red-team-ops | project-scope, recon, exploitation, post-exploitation, evidence-reporting | pre-engagement, intelligence-gathering, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| repo-scan | assessment-workflow | asset-mapping, vuln-analysis, vuln-verification, evidence-reporting | intelligence-gathering, vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| reverse-engineering-advanced | exploit-development | vuln-analysis, vuln-verification, exploitation, post-exploitation | vulnerability-analysis, exploitation, post-exploitation | field-assessment | verification | `verification-result.json` | 是 |
| safety-guard | agent-meta | project-scope, exploitation, post-exploitation | pre-engagement, exploitation, post-exploitation | preparation, plan-development, field-assessment | impact-validation | `impact-evidence.md` | 是 |
| sase-sse-attack | cloud-container | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| satellite-leo-security | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| scada-ics-security | hardware-ot | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| sdr-rf-attack | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| search-first | assessment-workflow | recon, asset-mapping | intelligence-gathering | field-assessment | discovery | `asset-inventory.json` | 否 |
| secret-management-attack | identity-attack | asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| security-bounty-hunter | assessment-workflow | vuln-analysis, vuln-verification, evidence-reporting | vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| security-misconfiguration | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| security-review | assessment-workflow | vuln-analysis, vuln-verification, evidence-reporting | vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| social-engineering | red-team-ops | project-scope, recon, exploitation, post-exploitation, evidence-reporting | pre-engagement, intelligence-gathering, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| social-intelligence | osint-recon | recon, asset-mapping, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| steganography | forensics | post-exploitation, evidence-reporting | post-exploitation, reporting | field-assessment, analysis-reporting | impact-validation | `impact-evidence.md` | 是 |
| storage-san-attack | platform-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| supply-chain-security | supply-chain-attack | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| terminal-ops | assessment-workflow | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| threat-hunting | defense-detection | evidence-reporting, remediation-retest | reporting | analysis-reporting, remediation-retest | reporting | `report-section.md` | 否 |
| threat-intel-platform-attack | osint-recon | recon, asset-mapping, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| tool-mastery | assessment-workflow | workflow-support | pre-engagement, intelligence-gathering, threat-modeling, vulnerability-analysis, exploitation, post-exploitation, reporting | preparation, plan-development, field-assessment, analysis-reporting, remediation-retest | orchestration | `stage-run.json` | 否 |
| uav-drone-security | mobility-vehicle | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| username-enumeration | osint-recon | recon, asset-mapping | intelligence-gathering | field-assessment | discovery | `asset-inventory.json` | 否 |
| username-profiling | osint-recon | recon, asset-mapping, threat-model | intelligence-gathering, threat-modeling | plan-development, field-assessment | discovery | `asset-inventory.json` | 否 |
| verification-loop | agent-meta | vuln-verification, remediation-retest | vulnerability-analysis, reporting | field-assessment, remediation-retest | verification | `verification-result.json` | 否 |
| voip-sip-attack | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| vpn-attack | network-attack | recon, asset-mapping, vuln-analysis, exploitation, post-exploitation | intelligence-gathering, vulnerability-analysis, exploitation, post-exploitation | field-assessment | impact-validation | `impact-evidence.md` | 是 |
| vulnerability-assessment | assessment-workflow | asset-mapping, vuln-analysis, vuln-verification, evidence-reporting | intelligence-gathering, vulnerability-analysis, reporting | field-assessment, analysis-reporting | verification | `verification-result.json` | 否 |
| web-access-control | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| web-auth-bypass | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| web-deserialization | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| web-sqli | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| web-ssrf | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| web-xss | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| web-xxe | web-appsec | asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
| wifi-pentest | wireless-telecom | recon, asset-mapping, vuln-analysis, vuln-verification, exploitation | intelligence-gathering, vulnerability-analysis, exploitation | field-assessment | verification | `verification-result.json` | 是 |
