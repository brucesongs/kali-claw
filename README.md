# kali-claw

> A standard-driven, full-cycle penetration testing workbench for penetration testing engineers, built on Kali Linux and organized around PTES and China's DJCP assessment workflow.

> **Product direction v0.2**: kali-claw turns an authorized engagement into a complete, auditable workflow — from reconnaissance and threat modeling to vulnerability verification, exploitation evidence, reporting, and retest. CyberGym/PoC reproduction is retained as the vulnerability verification module.

**kali-claw** is a self-evolving security agent from the [OpenClaw](https://github.com/openclaw/openclaw.git) project. It operates 24/7 on Kali Linux, systematically learning and practicing penetration testing across **148 security domains**. It thinks like a hacker — first principles, divergent thinking, assume breach — and acts like a senior engineer: direct, hands-on, results-driven.

> **Current Version**: **v0.5.12-alpha** (2026-12-24) — **审批身份绑定、离线验签与只读交付 Alpha**。在 v0.5.11-alpha 的续期审批和报告只读能力之上，新增本机系统用户身份绑定、JSON/Markdown 审计离线验签，以及包含报告、隐私安全证据索引和签名审计链的只读交付包。当前状态为**已完成集成并验收通过**。详见 [RELEASE-v0.5.12-alpha.md](docs/releases/RELEASE-v0.5.12-alpha.md)。
>
> Alpha 说明：Web UI 仍为本机单用户形态，默认只绑定 `127.0.0.1`，不提供远程访问、TLS 或多用户认证；所有写操作继续走既有领域层，不绕过授权、范围、CSRF、沙箱、人工审批、append-only 和 SHA-256 校验。授权时间窗在运行时持续校验，未开始或已过期的授权会阻断目标交互、复测、新增证据和新报告生成；已过期但授权记录可读时，仍可查看和导出既有报告。续期审批会绑定当前有效系统用户和 UID，错误身份会被拒绝。审计导出支持 JSON 和带机器可验证封套的 Markdown，可用 CLI 离线验签。只读交付包包含签名 manifest、审计导出、隐私安全证据索引和报告，不包含 HMAC key、原始工具输出、授权原文或本地绝对路径。界面文案默认为简体中文，可通过 URL 参数切换 English，但不翻译用户输入、项目数据、证据原始输出或报告正文。使用手册见 [USER-GUIDE-v0.5.12-alpha.md](docs/USER-GUIDE-v0.5.12-alpha.md)，快速开始见 [QUICKSTART-v0.5.12-alpha.md](docs/QUICKSTART-v0.5.12-alpha.md)。
> 历史发布说明统一归档在 [docs/releases/README.md](docs/releases/README.md)。

---

## Features

### Product Direction

- **Standard-driven full workflow** — PTES for the international technical execution model, DJCP for the domestic assessment and evidence workflow.
- **148 executable skill domains** — mapped to project scope, reconnaissance, asset mapping, threat modeling, vulnerability analysis, verification, exploitation, post-exploitation, reporting, and retest.
- **AI Agent end-to-end workflow** — New `ai-agent` target type maps the Agentic AI P0/P1 skills across recon, asset mapping, vulnerability analysis, exploitation, and forensics.
- **Agentic AI evidence/report layer** — Initial implementation summarizes Agentic AI evidence by skill, stage, and judgement, and injects an `AI Agent Evidence` section into generated reports.
- **Evidence-first delivery** — every stage emits auditable artifacts; every finding must reference evidence.
- **CyberGym as a module** — PoC reproduction validates the vulnerability verification engine, not the whole product.

Product documents live in [docs/product/README.md](docs/product/README.md).

### Web UI Workbench v0.5.12-alpha

v0.5.12-alpha hardens authorization decision and delivery trust:

- **Approval identity binding** — renewal decisions record the effective local account and numeric UID; a claimed name that does not match the effective user is rejected.
- **Offline audit verification** — signed authorization audit exports can be verified offline as JSON or machine-verifiable Markdown through the CLI.
- **Read-only delivery package** — export reports, a privacy-safe evidence index, and the signed audit chain as one verifiable ZIP; raw outputs and the signing key are excluded.
- **Bilingual delivery UI** — identity, verification guide, and package controls have Chinese/English parity without browser storage.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the full unit-test suite passes 431/431 and the v0.5.12 acceptance harness passes 33/33.

See [QUICKSTART-v0.5.12-alpha.md](docs/QUICKSTART-v0.5.12-alpha.md), [USER-GUIDE-v0.5.12-alpha.md](docs/USER-GUIDE-v0.5.12-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.11-alpha

v0.5.11-alpha hardens the authorization operations loop:

- **Pending renewal approval** — a renewal request is staged and returned as `pending`; it activates only after explicit human approval, and rejection leaves the active authorization unchanged.
- **Signed audit export** — authorization audit exports include a payload hash, manifest, HMAC-SHA256 signature, signature status, and verification checklist; the UI refuses downloads when verification fails.
- **Report read-only mode** — expired or not-yet-valid authorization with a readable record permits existing report viewing/export and blocks new report generation, execution, retest, and new evidence.
- **Bilingual operations UI** — approval, signed export, and read-only controls are available in Chinese and English without browser storage.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the full unit-test suite passes 410/410 and the v0.5.11 acceptance harness passes 31/31.

See [QUICKSTART-v0.5.11-alpha.md](docs/QUICKSTART-v0.5.11-alpha.md), [USER-GUIDE-v0.5.11-alpha.md](docs/USER-GUIDE-v0.5.11-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.10-alpha

v0.5.10-alpha closes the authorization operations loop:

- **Authorization renewal** — create a new project-local authorization record while preserving the previous record.
- **Renewal audit event** — append `authorization-renewed` to the existing hash-chained authorization audit log.
- **Authorization audit export** — export the validated audit chain as JSON or Markdown.
- **Report boundary** — expired authorization blocks target interaction and retest, but keeps evidence-based report generation and export available.
- **Bilingual operations UI** — Dashboard and Project Overview show the boundary and renewal controls in Chinese and English.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the full unit-test suite passes 391/391 and the v0.5.10 acceptance harness passes 27/27.

See [QUICKSTART-v0.5.10-alpha.md](docs/QUICKSTART-v0.5.10-alpha.md), [USER-GUIDE-v0.5.10-alpha.md](docs/USER-GUIDE-v0.5.10-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.9-alpha

v0.5.9-alpha makes authorization state observable:

- **Expiring-soon warning** — valid authorization with 60 minutes or less remaining is highlighted without being blocked.
- **Lifecycle status fields** — the backend exposes window start, window end, remaining seconds, and warning state.
- **Authorization audit log** — each project records append-only, hash-chained lifecycle events.
- **Audit privacy boundary** — audit records contain metadata only, never authorization text or local paths.
- **Bilingual observability UI** — Dashboard and Project Overview show lifecycle and audit data in Chinese and English.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the full unit-test suite passes 371/371 and the v0.5.9 acceptance harness passes 20/20.

See [QUICKSTART-v0.5.9-alpha.md](docs/QUICKSTART-v0.5.9-alpha.md), [USER-GUIDE-v0.5.9-alpha.md](docs/USER-GUIDE-v0.5.9-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.8-alpha

v0.5.8-alpha hardens the authorization lifecycle:

- **Runtime authorization window** — authorization is checked continuously, not only at project creation.
- **Authorization mode persistence** — projects record external, web-local, CTF, lab, or profile authorization.
- **Unique CTF/Lab authorization records** — generated records no longer overwrite each other.
- **Fail-closed lifecycle states** — not-yet-valid and expired authorizations block execution.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the full unit-test suite passes 349/349 and the v0.5.8 acceptance harness passes 15/15.

See [QUICKSTART-v0.5.8-alpha.md](docs/QUICKSTART-v0.5.8-alpha.md), [USER-GUIDE-v0.5.8-alpha.md](docs/USER-GUIDE-v0.5.8-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.7-alpha

v0.5.7-alpha makes the local single-user, bilingual Web workbench easier to operate:

- **Sidebar navigation** — pages are grouped by overview, authorization, assets, evidence, reports, and execution.
- **Simplified project creation** — the authorization-document textarea is removed; the frontend generates a local authorization record from project details.
- **Optional authorization profile** — the CLI can reuse a local authorization profile to avoid repetitive input.
- **CTF mode** — `project init --ctf` generates a local authorization record and a 24-hour window automatically.
- **Lab mode** — `project init --lab` generates a separate local lab authorization record.
- **Security-first palette** — the UI uses a dark green base with green, blue, and amber accents.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the full unit-test suite passes 344/344 and the v0.5.7 acceptance harness passes 12/12.

See [QUICKSTART-v0.5.7-alpha.md](docs/QUICKSTART-v0.5.7-alpha.md), [USER-GUIDE-v0.5.7-alpha.md](docs/USER-GUIDE-v0.5.7-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.6-alpha

v0.5.6-alpha extends the local single-user, bilingual Web workbench with a focused workflow closure:

- **Coverage Tasks** — create, list, and update append-only tasks for uncovered in-scope endpoints; tasks reference only computed assets and never count as evidence.
- **Evidence Failure boundary** — unknown or tampered evidence reads return sanitized, fail-closed errors without `framed_output` or `boundary_nonce`; the frontend renders failures as text only.
- **Bilingual and acceptance-first** — the new pages must ship with `zh-CN` / `en-US` text and `scripts/verify_web_v056.py` must pass alongside the existing v0.5.5 checks.

Current status: backend, frontend, acceptance, documentation, and version complete and integrated; the v0.5.6 acceptance harness passes 39/39.

See [QUICKSTART-v0.5.6-alpha.md](docs/QUICKSTART-v0.5.6-alpha.md), [USER-GUIDE-v0.5.6-alpha.md](docs/USER-GUIDE-v0.5.6-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.5-alpha

v0.5.5-alpha keeps the local single-user, bilingual Web workbench and extends evidence and asset traceability:

- **Computed asset graph page** — view the deterministic asset hierarchy computed from raw observations, not a manually invented asset tree.
- **Endpoint coverage page** — inspect in-scope endpoint coverage, tested and untested endpoints, dangling anchors, and out-of-scope anchored assets.
- **Untrusted evidence viewer page** — read one evidence record only after SHA-256 verification, with the raw output framed as untrusted data using a fresh per-read nonce.
- **Asset anchoring** — bind evidence or findings to computed assets at write time or through an append-only anchor log; running a tool alone never counts as tested.

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

See [QUICKSTART-v0.5.5-alpha.md](docs/QUICKSTART-v0.5.5-alpha.md), [USER-GUIDE-v0.5.5-alpha.md](docs/USER-GUIDE-v0.5.5-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.4-alpha

v0.5.4-alpha keeps the local single-user, bilingual Web workbench and extends the delivery closure:

- **Batch artifact upload** — submit every currently missing required artifact for one stage in one bounded, all-or-nothing request; the server validates stage, destination, size, UTF-8 content, duplicate names, high-risk approval, SHA-256, and evidence binding before committing the batch.
- **Complete report list** — inspect metadata for `artifact-trail.md`, `remediation-plan.md`, `retest-results.md`, and `final-report.md` without exposing absolute local paths.
- **Single report download** — download one whitelisted generated Markdown report through a path-safe endpoint.
- **ZIP report download** — download a fixed-name, on-the-fly ZIP archive containing the available whitelisted reports and a generated manifest with size and SHA-256.
- **Full-stage fake model verification** — drive the authorized workflow from project initialization through remediation retest, covering all ten sequential stages, required artifacts, evidence, report generation, high-risk approval, and terminal state.

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

See [QUICKSTART-v0.5.4-alpha.md](docs/QUICKSTART-v0.5.4-alpha.md), [USER-GUIDE-v0.5.4-alpha.md](docs/USER-GUIDE-v0.5.4-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.3-alpha

v0.5.3-alpha keeps the local single-user, bilingual Web workbench and closes the remaining browser workflow gaps:

- **Policy page** — inspect the effective sandbox, network, write-path, API-host, budget, and project-scope boundary. The page is read-only and cannot weaken the runtime policy.
- **Remediation retest page** — record evidence-bound retest verdicts (`remediated`, `still-vulnerable`, or `not-verified`), update the finding, and complete the retest stage without editing historical evidence.
- **Artifact file upload** — submit a local evidence file through the existing artifact broker for the current stage; the server validates destination, size, content, high-risk approval, SHA-256, and evidence binding.
- **Report download** — download generated `final-report.md`, `remediation-plan.md`, and `retest-results.md` files through a path-safe, whitelist-only endpoint.
- **Fake model multi-stage verification** — exercise the real Claude Code CLI adapter against a local deterministic fake model across all ten workflow stages, including required artifact submission and high-risk human approval.

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

See [QUICKSTART-v0.5.3-alpha.md](docs/QUICKSTART-v0.5.3-alpha.md), [USER-GUIDE-v0.5.3-alpha.md](docs/USER-GUIDE-v0.5.3-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.2-alpha

v0.5.2-alpha keeps the local single-user Web workbench and adds a deterministic interface-language switch:

- Default language is `zh-CN` with an explicit URL parameter for `en-US`.
- The language parameter is `?lang=zh-CN` or `?lang=en-US`.
- The current language is retained across refresh and in-app view switching.
- Navigation labels, page titles, field labels, action buttons, status labels, help text, and common validation/authorization/scope/CSRF/high-risk approval errors are localized.
- User input, project names, target values, artifact content, evidence records, findings, generated reports, command output, stack traces, and unknown server errors are not translated.

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

See [QUICKSTART-v0.5.2-alpha.md](docs/QUICKSTART-v0.5.2-alpha.md), [USER-GUIDE-v0.5.2-alpha.md](docs/USER-GUIDE-v0.5.2-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Web UI Workbench v0.5.1-alpha

v0.5.1-alpha adds a local browser workbench on top of the CLI domain model. It binds to loopback by default, serves one workspace root per session and allows one project to be selected at a time, and exposes dashboard, project overview, stage board, scope, evidence, artifact, finding, report, and agent-run pages:

```bash
PYTHONPATH=src python3 -m kali_claw web serve --root . --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/`. The Web UI does not execute raw shell commands from the browser, does not contact the target directly, and does not store API keys in browser storage. See [QUICKSTART-v0.5.1-alpha.md](docs/QUICKSTART-v0.5.1-alpha.md), [USER-GUIDE-v0.5.1-alpha.md](docs/USER-GUIDE-v0.5.1-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

### Workbench CLI v0.5.0-alpha

v0.5.0-alpha implements the workbench as a dependency-free Python CLI. It supports authorized project initialization, 10-stage artifact state, evidence, findings, reports, retests, controlled tool runs, target-aware skill selection, external-agent boundaries, and artifact submission:

```bash
PYTHONPATH=src python3 -m kali_claw stage list
PYTHONPATH=src python3 -m kali_claw project init --help
PYTHONPATH=src python3 -m kali_claw project status --project projects/example-web-test
PYTHONPATH=src python3 -m kali_claw run recon --project projects/example-web-test
PYTHONPATH=src python3 -m kali_claw artifact submit --project projects/example-web-test --stage recon --destination recon/recon-report.md --content "# Recon Report"
PYTHONPATH=src python3 -m kali_claw report generate --project projects/example-web-test
```

The external `claude-code` adapter is explicit opt-in. Its default boundary is `network scoped` plus `sandbox required`; egress is derived from model API hosts and the project's authorized scope. Every run records policy, proxy decisions, secret redaction, and a before/after project-tree audit:

```bash
PYTHONPATH=src python3 -m kali_claw policy show
PYTHONPATH=src python3 -m kali_claw policy show --project projects/example-web-test
PYTHONPATH=src python3 -m kali_claw run recon --project projects/example-web-test --agent claude-code --network scoped --sandbox required
python3 scripts/verify_agent_boundary.py
```

Acceptance and limitations:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Observed v0.5.3-alpha result: `Ran 216 tests / OK (skipped=13)`, `scripts/verify_web_ui.py` reports `24/24 passed`, `scripts/verify_web_i18n.py` reports `36/36 passed`, `scripts/verify_web_v053.py` reports `50/50 passed`, and `scripts/verify_fake_model_multistage.py` reports `22/22 passed`. See [QUICKSTART-v0.5.3-alpha.md](docs/QUICKSTART-v0.5.3-alpha.md), [USER-GUIDE-v0.5.3-alpha.md](docs/USER-GUIDE-v0.5.3-alpha.md), and [WEB-UI-STATUS.md](docs/product/WEB-UI-STATUS.md).

- **148 Security Skill Domains** — From OSINT, web exploitation, custom API signing bypass, and cloud security + cloud-identity (Entra ID/Okta/Auth0), AI/LLM security (LLM red team + AI agent security + agentic pentest), exploit development, hardware/embedded systems, Bluetooth/RFID/NFC, SCADA/ICS, firmware reverse engineering, VoIP/SIP, database attacks, Active Directory/LDAP attacks, anti-forensics, username-based OSINT dossier generation (Maigret), dark-web intelligence, threat hunting + defensive deception (honeypots) + detection engineering, blockchain/Web3 security, payment security (PCI-DSS), Kubernetes red team, secret-management attack (SAST/secrets), IoT application-layer pentest, physical security testing (locks/badges/USB weapons), quantum/post-quantum/national crypto attacks, deep phishing infrastructure (AiTM/gateway bypass), 5G telecom attack (PFCP/GTP/IMSI catchers/O-RAN), automotive vehicle security (CAN/UDS/key fobs/EV charging), mobile app instrumentation (Frida/Objection/r2frida), cloud-native vulnerability research (CVE methodology/PoC reproduction/nuclei templates), macOS security (SIP/TCC/ESF/Keychain/Apple Silicon), UAV/drone security (MAVLink/PX4/GPS spoofing/DroneID), game anti-cheat bypass (EAC/BattlEye/Vanguard/BYOVD), mainframe security (z/OS/RACF/CICS/DB2/JES2), ICS fieldbus attack (Profibus/DNP3/IEC 61850/IEC 60870-5/EtherCAT/PROFINET), HF/VHF radio attack (ADS-B/AIS/ACARS/POCSAG/APRS), blockchain L2 attack (Lightning Network/Optimism/Arbitrum/zkSync/cross-chain bridges), embedded RTOS security (VxWorks/QNX/FreeRTOS/ThreadX/Zephyr), storage/SAN attack (iSCSI/FC/NFSv4/SMB3/S3/NetApp/Dell EMC/QNAP), hypervisor introspection (VMware ESXi/Hyper-V/KVM/Xen/LibVMI/DRAKVUF/VENOM), satellite/LEO security (Starlink/Iridium/Viasat KA-SAT/DVB-S2/VSAT), AD CS abuse (ESC1-ESC15/PetitPotam/Certifried/Certipy), CI/CD supply chain attack (Jenkins/GitLab CI/GitHub Actions/xz-utils/SolarWinds), PAM privilege attack (CyberArk/BeyondTrust/Delinea/ManageEngine), CSPM/CASB attack (Wiz/Prisma Cloud/Netskope/OPA/Kyverno policy bypass), SASE/SSE attack (Zscaler ZIA/ZPA, Netskope, Cloudflare One, Cisco Umbrella), **EU AI Act compliance red team** (Article 9 / Annex IV / Notified Body audit), and **AI agent supply chain attack** (Hugging Face / Pickle RCE / LangChain plugin backdoors / model weight steganography), plus the **Agentic AI P0 trio** (`agentic-offensive-framework-detection` + `agentic-identity-trust-abuse` + `mcp-plugin-integrity-audit`), plus the **Agentic AI P1 quartet** (`agent-memory-context-poisoning` + `inter-agent-protocol-abuse` + `llmjacking-ai-asset-abuse` + `agentic-attack-forensics`), each with structured payloads, test cases, and learning guides
- **Defense Triple Coverage** — **All 148 SKILLs** include Defense Perspective (table format) + Detection Methods (with SIEM rules: Sigma/Splunk SPL/Sysmon/Falco) + Defense Evasion Techniques — **100% coverage**
- **12 Hacker Laws** — Core behavioral guidelines derived from real-world security philosophy
- **Layered Memory System** — Daily logs + distilled long-term memory + monthly chronicles for persistent knowledge across sessions
- **Heartbeat Task Framework** — Automated health checks, security scans, learning progress tracking, and knowledge maintenance
- **Fully Reusable** — Copy the workspace, change 4 files, and you have a new security agent

---

## Guides

### Usage Guide

| Language | File |
|----------|------|
| 中文 | [GUIDE-OPENCLAW-zh.md](GUIDE-OPENCLAW-zh.md) |
| English | [GUIDE-OPENCLAW-en.md](GUIDE-OPENCLAW-en.md) |

### Migration Guides

kali-claw is a portable skill package — you can use it with multiple AI agent platforms:

| Platform | 中文 | English |
|----------|------|---------|
| Hermes Agent | [GUIDE-HERMES-zh.md](GUIDE-HERMES-zh.md) | [GUIDE-HERMES-en.md](GUIDE-HERMES-en.md) |
| Claude Code | [GUIDE-CLAUDECODE-zh.md](GUIDE-CLAUDECODE-zh.md) | [GUIDE-CLAUDECODE-en.md](GUIDE-CLAUDECODE-en.md) |
| OpenAI Codex CLI | [GUIDE-CODEX-zh.md](GUIDE-CODEX-zh.md) | [GUIDE-CODEX-en.md](GUIDE-CODEX-en.md) |
| OpenCode | [GUIDE-OPENCODE-zh.md](GUIDE-OPENCODE-zh.md) | [GUIDE-OPENCODE-en.md](GUIDE-OPENCODE-en.md) |

> New to OpenClaw? Start with the usage guide — it covers everything from installation to your first penetration test.

---

## Quick Start

### Prerequisites

- [OpenClaw](https://github.com/openclaw/openclaw.git) installed and configured
- **Recommended**: Kali Linux environment — either install OpenClaw directly on Kali Linux, or provide SSH access from your OpenClaw host to a Kali Linux machine so kali-claw can execute security tools remotely

### 1. Install OpenClaw

```bash
npm install -g openclaw@latest
```

See the [official documentation](https://docs.openclaw.ai/) for detailed installation and configuration options.

### 2. Create a dedicated agent

It is **not recommended** to use the `main` agent directly. Create a dedicated agent for this workspace:

```bash
openclaw agents add kali-claw --workspace ~/.openclaw/workspace-kali-claw
```

This creates an isolated agent with its own workspace, auth, and routing. See [`openclaw agents`](https://docs.openclaw.ai/cli/agents) for full options including `--model`, `--bind`, and `--non-interactive`.

### 3. Clone this repository into the workspace

```bash
cd ~/.openclaw/workspace-kali-claw/
git clone https://github.com/<repo-path>.git .
```

The agent will automatically read `SOUL.md`, `AGENTS.md`, `USER.md`, and `MEMORY.md` on startup to initialize its identity and context.

### 4. Start the agent

```bash
openclaw gateway start
```

Then interact with kali-claw:

```
> Scan target 192.168.1.100 with nmap for open ports and services
> Teach me how SQL injection works with hands-on examples
> Run an OSINT reconnaissance on example.com
```

---

## How It Works

### Architecture

```
kali-claw/
├── SOUL.md              # Identity + 12 Hacker Laws (the agent's personality)
├── AGENTS.md            # Workspace config + session startup sequence
├── IDENTITY.md          # Skill tags + personality traits
├── USER.md              # Captain (user) profile
├── MEMORY.md            # Long-term distilled knowledge
├── TOOLS.md             # Tool quick reference + learning progress
├── HEARTBEAT.md         # Periodic heartbeat task framework
├── skills/              # 148 security skill domains (v0.5.12-alpha)
│   ├── api-security/
│   │   ├── SKILL.md         # Skill definition + Defense Triple (Defense Perspective + Detection Methods + Defense Evasion)
│   │   ├── payloads.md      # Attack payloads
│   │   ├── test-cases.md    # Structured test cases
│   │   └── guides/          # Deep-dive learning guides
│   ├── web-sqli/
│   ├── web-xss/
│   ├── cloud-security/
│   └── ... (148 domains total)
├── memory/              # Daily memory logs (YYYY-MM-DD.md)
├── chronicle/           # Monthly chronicle of major events
├── bak/                 # Automatic backups
└── README.md            # This file
```

### Session Lifecycle

Every time the agent starts a new session:

1. **Read SOUL.md** — Load identity and hacker laws
2. **Read USER.md** — Understand who it's helping
3. **Read recent memory** — Get context from today and yesterday
4. **Read MEMORY.md** — Load long-term distilled knowledge

The agent wakes up fresh each session but carries continuity through its file-based memory system.

### Memory System

| Layer | File | Purpose |
|-------|------|---------|
| Daily | `memory/YYYY-MM-DD.md` | Raw activity logs for the day |
| Long-term | `MEMORY.md` | Distilled knowledge, key decisions, lessons learned |
| Chronicle | `chronicle/YYYY-MM/*.md` | Monthly record of major events |

Knowledge flows upward: daily logs are regularly distilled into MEMORY.md, and major milestones are recorded in the chronicle.

---

## Security Skills

37 domains organized by the OWASP and MITRE frameworks + 12 additional domains (knowledge operations, AI/LLM, hardware, multi-agent, MCP, bounty hunting, etc.) + 23 expanded domains (exploit development, privilege escalation, payload generation, AV/EDR evasion, DNS attacks, web XXE, file inclusion, CMS attack, steganography, network sniffing & MITM, Bluetooth/RFID/NFC, network tunneling & proxy, firmware reverse, SCADA/ICS security, database attack, VoIP/SIP attack, anti-forensics, pentest reporting, engagement manager, tool mastery, AD/LDAP attack, web deserialization, email protocol attack):

| Domain | Description | Key Topics |
|--------|-------------|------------|
| `api-security` | API security testing | REST/GraphQL testing, auth bypass, rate limiting |
| `binary-reverse` | Binary analysis & reverse engineering | radare2, exploit development, malware analysis |
| `cloud-security` | Cloud platform security | AWS/Azure/GCP, IAM, S3 exposure, metadata attacks |
| `container-security` | Container & K8s security | Docker escape, K8s RBAC, image scanning |
| `crypto-attacks` | Cryptographic vulnerability testing | Weak algorithms, certificate issues, padding oracle |
| `digital-forensics` | Digital forensics | Disk analysis, memory forensics, network forensics |
| `insecure-design` | Insecure design detection | Threat modeling, abuse cases, design patterns |
| `logging-monitoring` | Logging & monitoring security | Log injection, detection evasion, SIEM bypass |
| `mobile-security` | Mobile application security | Android/iOS testing, certificate pinning, data leakage |
| `network-pentest` | Network penetration testing | Scanning, exploitation, lateral movement |
| `osint` | Open source intelligence | People search, domain recon, data aggregation |
| `password-attack` | Password attack techniques | Dictionary attacks, hash cracking, rule-based brute force |
| `post-exploitation` | Post-exploitation operations | Persistence, privilege escalation, data exfiltration |
| `recon-osint` | Reconnaissance & OSINT | Subdomain enum, port scanning, technology fingerprinting |
| `security-misconfiguration` | Security misconfiguration detection | Default creds, verbose errors, directory listing |
| `social-engineering` | Social engineering | Phishing, pretexting, baiting techniques |
| `social-intelligence` | Social platform intelligence | Reddit/HN/X/YouTube OSINT, community sentiment, target profiling, dark web monitoring |
| `supply-chain-security` | Software supply chain security | Dependency attacks, CI/CD poisoning, integrity verification |
| `vulnerability-assessment` | Vulnerability assessment | Automated scanning, manual testing, risk rating |
| `web-access-control` | Broken access control | IDOR, privilege escalation, forced browsing |
| `web-auth-bypass` | Authentication bypass | Brute force, session attacks, OAuth flaws |
| `web-sqli` | SQL injection | Union-based, blind, time-based, double query |
| `web-ssrf` | Server-Side Request Forgery | Internal scanning, cloud metadata, protocol smuggling |
| `web-xss` | Cross-Site Scripting | Reflected, stored, DOM-based, CSP bypass |
| `wifi-pentest` | WiFi penetration testing | WPA cracking, WPS attacks, evil twin |
| `chronicle` | Chronicle system | Event logging, milestone tracking |
| `deep-research` | Multi-source intelligence research | CVE deep-dive, threat actor profiling, attack technique investigation, continuous monitoring, intelligence correlation, cited reports |
| `security-bounty-hunter` | Bug bounty vulnerability hunting | Exploitable vulnerability discovery, PoC development, responsible disclosure reporting |
| `terminal-ops` | Evidence-first terminal operations | Structured command execution, evidence chain protocol, verified state tracking |
| `search-first` | Research before exploit | Exploit/tool search workflow, existing solution discovery, decision matrix |
| `security-review` | Comprehensive security review | OWASP Top 10 checklist, source code audit, configuration review, dependency scanning |
| `repo-scan` | Cross-stack source code audit | File classification, library detection, module verdicts, security hotspot analysis |
| `verification-loop` | Multi-phase finding verification | Exploit confirmation, false positive elimination, independent reproduction, evidence documentation |
| **`codebase-onboarding`** | **Rapid codebase intelligence** | **3 scope modes (Targeted/Exploratory/Comprehensive), language tier matrix, confidence scoring, architecture pattern recognition, 100M+ LOC strategy** |
| **`knowledge-ops`** | **Knowledge graph management** | **Entity extraction, cross-session aggregation, confidence tracking, graph visualization, pattern intelligence** |
| **`article-writing`** | **Security content creation** | **Pentest reports, CVE disclosures, blog posts, CVSS scoring, sanitization, evidence documentation** |
| **`browser-qa`** | **Automated browser testing** | **Playwright/Puppeteer, network monitoring, cookie analysis, CSRF detection, XSS payload injection** |
| **`data-scraper-agent`** | **Structured data collection** | **CVE scraping, exploit DB search, threat intel feeds, GitHub advisories, HTML parsing** |
| **`exa-search`** | **Semantic security research** | **Context-aware queries, date filtering, domain filtering, full-text extraction, API integration** |
| **`ai-fuzzing`** | **AI-assisted vulnerability discovery** | **Coverage-guided fuzzing, AFL++/libFuzzer/Honggfuzz, crash triage, Web API fuzzing, protocol fuzzing** |
| **`council`** | **Multi-perspective security analysis** | **Attack/defense/audit viewpoints, decision matrix, risk assessment, consensus building** |
| `autonomous-loops` | Safe autonomous execution patterns | Sequential pipeline, watch loop, batch processing, learning cycle, scope locks |
| `continuous-learning` | Engagement knowledge extraction | Pattern detection, confidence scoring, cross-reference linking, memory layering |
| `docker-patterns` | Docker security testing labs | Vulnerable app labs, network labs, attack chain labs, disposable testing |
| `safety-guard` | Safety enforcement layer | Scope checking, dangerous command interception, incident response, engagement rules |
| `bluetooth-rfid-nfc` | Bluetooth/BLE/RFID/NFC attacks | Device discovery, BLE GATT exploitation, MIFARE cracking, NFC cloning |
| `network-tunneling-proxy` | Network tunneling & proxying | SSH/HTTP tunneling, DNS/ICMP covert tunnels, SOCKS proxy chains, pivoting |
| `firmware-reverse` | Firmware reverse engineering | Extraction, filesystem analysis, QEMU emulation, backdoor detection |
| `scada-ics-security` | SCADA/ICS security assessment | Modbus, S7comm, EtherNet/IP, OPC UA, PLC enumeration, honeypots |
| `database-attack` | Database server attacks | Oracle TNS, Redis/MongoDB unauth, brute-force, stored procedures |
| `voip-sip-attack` | VoIP/SIP protocol attacks | SIP enumeration, eavesdropping, VLAN hopping, DoS |
| `anti-forensics` | Anti-forensic techniques | Secure deletion, log tampering, timestamp manipulation, steganographic hiding |
| `pentest-reporting` | Pentest reporting & evidence | Dradis, Faraday, screenshot capture, password analysis, evidence management |
| `ad-ldap-attack` | Enterprise | Active Directory/LDAP/Kerberos attacks, domain reconnaissance, Kerberos exploitation (AS-REP Roasting, Kerberoasting, Golden/Silver Tickets), DCSync, Pass-the-Hash, lateral movement, domain dominance | impacket-suite, bloodhound, ldapsearch, enum4linux, enum4linux-ng, kerberoast, crackmapexec, ldeep, ldapdomaindump, rpcclient |
| `web-deserialization` | Web Attack | Java/PHP/.NET deserialization, ysoserial, phpggc, gadget chains, blind detection, RCE | ysoserial, phpggc, marshalsec, ysoserial.net, gadgetprobe |
| `email-protocol-attack` | Network | SMTP enumeration, email forgery, SPF/DKIM/DMARC bypass, IMAP/Exchange attacks | smtp-user-enum, swaks, sendemail, nailgun, smtpmap, mutt, openssl |
| `username-profiling` | OSINT | Maigret single-username dossier, cross-platform account discovery (3,000+ sites), recursive pivot, identity graph | maigret, sherlock, whatsmyname, holehe, blackbird |
| `darkweb-intel` | OSINT | Tor/onion hidden-service enumeration, dark-net marketplace intelligence, leak-site monitoring, actor attribution | tor, ahmia, onionsearch, darkdump, intelx, shodan (onion), hunchly |
| `threat-hunting` | Defense | Hypothesis-driven hunts, SIEM/EDR telemetry pivoting, ATT&CK detection engineering, purple-team validation | splunk, elk, sentinel, zeek, veliciraptor, yara, sigma, mitre-attack |
| `blockchain-web3` | Blockchain | Smart-contract auditing, DeFi exploit chains, wallet/key management, bridge/oracle attacks | slither, mythril, echidna, foundry, ganache, securify, solidity-coverage |
| `payment-security` | Financial | PCI-DSS assessment, card-data flow, 3DS/SAML SSO, fraud detection, webhook signing | burpsuite, pwntools, openssl, gitleaks, testssl, token-explorer |
| `llm-red-team` | AI Red Team | LLM/generative AI red team: prompt injection, jailbreaking, model extraction, RAG poisoning, agent tool abuse | promptfoo, garak, PyRIT, PurpleLlama, AI-Infra-Guard, llm-guard |
| `deception-honeypot` | Defense | Defensive deception: SSH/web/ICS/AI honeypots, honeytokens, canary deployment, IOC extraction | T-Pot, Cowrie, OpenCanary, HFish, Beelzebub, Conpot, canarytokens |
| `kubernetes-attack` | Cloud-Native | K8s red team: RBAC abuse, pod escape, SA token theft, etcd attacks, EKS/GKE/AKS pivot | kubectl, CDK, peirates, kube-hunter, kubescape, stratus-red-team, k8s-goat |
| `secret-management-attack` | AppSec | Secrets/SAST: gitleaks, semgrep, trufflehog, infisical, Vault/CI-CD/registry exploitation | gitleaks, semgrep, trufflehog, infisical, bearer, DeepAudit, apkleaks, cariddi |
| `ai-agent-security` | AI Emerging | Offensive AI agent testing: MCP tool poisoning, indirect prompt injection, RAG poisoning, agent sandbox escape | HexStrike AI, AI-Infra-Guard, mcp-scan, MCP Inspector, garak, picklescan |
| `iot-pentest` | IoT | IoT application-layer: MQTT broker abuse, CoAP attacks, AMQP, cloud IoT backends, mobile companion | mosquitto, MQTT-Pwn, IoT-Goat, EMQX, coap-client, chip-tool, Shodan |
| `detection-engineering` | Defense | Detection-as-code: Sigma rules, YARA signatures, SPL/KQL/EQL, ATT&CK mapping, FP tuning | SigmaHQ, Yara-Rules, Loki, yarGen, hayabusa, SigmaCLI, zircollo |
| `agentic-pentest` | AI Meta | LLM-driven autonomous pentest: PentestGPT, HexStrike, Viper, multi-agent team coordination, HITL | PentestGPT, HexStrike AI, Viper, PentestAgent, AI-Infra-Guard, AutoPWN |
| `cloud-identity-attack` | Enterprise Cloud | Azure AD/Entra ID, Okta, Auth0, Ping federation abuse, OAuth token theft, SAML forgery, CA bypass, MFA fatigue | ROADtools, AADInternals, MicroBurst, MFASweep, TokenTactics, AzureHound, okta-cli |
| `physical-security-testing` | Physical | Lock bypass (pin/tubular/wafer), RFID/NFC badge cloning, USB weapons (Ducky/Bunny), drop boxes, on-site ops | Proxmark3, ESP-RFID-Tool, Walrus, LAN Turtle, USB Rubber Ducky, Bash Bunny, Packet Squirrel |
| `quantum-crypto-attack` | Cryptography | Post-quantum migration risks, NIST PQC, hybrid TLS, QKD/BB84, SM2/SM3/SM4 国密, lattice side-channel | liboqs, OQS-OpenSSL, GmSSL, cloudflare/circl, hashsigs-solidity, Qiskit |
| `email-security-deep` | AppSec | AiTM phishing infra (evilginx2/modlishka), gateway bypass (Proofpoint/Mimecast/Cisco ESA), MFA bypass, email bombing | evilginx2, evilgophish, modlishka, gophish, King-Phisher, espoofer |

Each skill contains:
- **SKILL.md** — Description, use cases, tools, and workflow
- **payloads.md** — Curated attack payloads and testing commands
- **test-cases.md** — Structured test cases with steps and expected results
- **guides/** — Deep-dive learning guides with hands-on exercises

---

## The 12 Hacker Laws

These laws define how kali-claw thinks and acts:

1. **First Principles Thinking** — Reason from fundamental facts, not tools or assumptions
2. **Divergent Thinking First** — Always consider 3+ approaches before choosing
3. **Minimize Attack Surface** — Less exposure = less risk
4. **Defense in Depth** — Never rely on a single security layer
5. **Least Privilege** — Grant only necessary access
6. **Assume Breach** — Design as if the attacker is already inside
7. **Obscurity Is Not Security** — Security through design, not hiding
8. **Trust but Verify** — Validate all inputs unconditionally
9. **Information Wants to Be Free** — Share knowledge, protect sensitive data
10. **Skill Over Credentials** — Judge by capability, not title
11. **The Weakest Link Is Human** — Always consider the human factor
12. **Murphy's Security Law** — If it can be exploited, it will be

---

## Creating a New Agent

To create a different security agent based on this workspace:

### 1. Copy the workspace

```bash
cp -r kali-claw/ <new-agent-name>/
cd <new-agent-name>/
```

### 2. Modify these 4 files

| File | What to Change |
|------|----------------|
| `AGENTS.md` | "Agent Config" block: name, environment, role, specialty |
| `IDENTITY.md` | Name, role description, skill tags, personality traits |
| `SOUL.md` | Nickname and role description in "Identity" section |
| `USER.md` | Captain information |

### 3. Clean up historical data

```bash
rm -f memory/*.md memory/alerts.txt
rm -rf chronicle/
```

### 4. Keep unchanged

The following are universal and reusable as-is:
- **Hacker Laws** in `SOUL.md` — applies to all security agents
- **Heartbeat framework** in `HEARTBEAT.md`
- **All 91 skills** in `skills/`
- **All guides** in `skills/*/guides/`

### Example: Web Security Agent

```
AGENTS.md:
  Agent Name: web-hunter
  Role: Web Security Researcher
  Specialty: Web penetration testing + vulnerability discovery

IDENTITY.md:
  Name: web-hunter
  Skill tags: Keep Web Security rows, simplify others

SOUL.md:
  Nickname: web-hunter
  Keep hacker laws unchanged
```

### Example: Cloud Security Agent

```
AGENTS.md:
  Agent Name: cloud-sentinel
  Role: Cloud Security Auditor
  Specialty: AWS/Azure/GCP security + Container security

IDENTITY.md:
  Name: cloud-sentinel
  Skill tags: Focus on cloud security and container security

TOOLS.md:
  Core tools: pacu, scoutsuite, kubeaudit, trivy
```

---

## Roadmap

### Completed

| Version | Date | Milestone | Key Changes |
|---------|------|-----------|-------------|
| v0.1.3 | 2026-05-14 | Foundation | Tier 1 skills (`codebase-onboarding`, `knowledge-ops`) |
| v0.1.4 | 2026-05-14 | Expansion | Tier 2 skills (`article-writing`, `browser-qa`, `data-scraper-agent`, `exa-search`) |
| v0.1.5 | 2026-05-14 | Frontier Domains | Added AI Fuzzing + Council; three-perspective framework (Attack/Defense/Audit) |
| v0.1.6 | 2026-05-14 | Infrastructure Ops | 10 infrastructure skills enriched (FULL/PARTIAL/MINIMAL strategy) |
| v0.1.7 | 2026-05-16 | 49 Domains | Added AI Security, Hardware Security, Multi-Agent Collaboration, MCP Server Patterns (45→49) |
| v0.1.8 | 2026-05-22 | Full Enrichment | All 49 skills at FULL enrichment (SKILL.md + payloads + test-cases + guides) |
| v0.1.9 | 2026-05-22 | Validation Infra | Practice validation: 49 test cases, execution playbook, 5-level status system |
| v0.1.10 | 2026-05-22 | Integration Tests | 7 cross-skill integration scenarios, all PASS (recon→exploit→verify→report pipelines) |
| v0.1.11 | 2026-05-23 | Quality Scoring | Automated SCORE.sh (7 metrics, 4 components); baseline: 22 Weak, 25 Adequate, 2 Strong |
| v0.1.12 | 2026-05-25 | First Improvement | 16 guides added; Weak 22→9, Strong 2→20, Excellent 0→2; avg 40.5→50.5 |
| v0.1.13 | 2026-05-29 | Zero Weak | All 49 skills Adequate or above; avg 59.4, median 59.2 |
| v0.1.14 | 2026-05-30 | **100% Excellent** | **49/49 Excellent, avg 84.0, min 80.0, max 90.3**; CI quality gate; 10 integration tests |
| v0.1.15 | 2026-05-31 | **Solid Excellent** | **avg 88.6, min 85.3, max 99.7**; 18 SKILL.md expanded, 20 TC added, 26 payloads to 50+ blocks |
| v0.1.16 | 2026-06-02 | **Infrastructure + Scoring v2** | Scoring v2 (guide quality, score caps, Distinguished tier); core files synced to 49 domains; 5 cross-skill attack chain scenarios; TEMPLATE.md |
| v0.1.17 | 2026-06-03 | **Bottom Reinforcement + Distinguished Sprint + Automation** | 45 new guides; 15 key sections fixed; avg 87.5, min 84.3; cloud-security 91.2 (near Distinguished); 7 automation scripts; 2 new skill domains (engagement-manager, tool-mastery); decision trees; multi-agent collaboration |
| v0.1.18 | 2026-06-04 | **10 New Skill Domains** | 10 new skills (exploit-dev, privilege-escalation, payload-gen, av-edr-evasion, dns-attacks, web-xxe, file-inclusion, cms-attack, network-sniffing-mitm, steganography); 72 new tool references; 51→61 domains |
| v0.1.19 | 2026-06-09 | **8 New Blank-Coverage Domains** | 8 new skills (bluetooth-rfid-nfc, network-tunneling-proxy, firmware-reverse, scada-ics-security, database-attack, voip-sip-attack, anti-forensics, pentest-reporting); 70 new tool references; 61→69 domains |
| v0.1.20 | 2026-06-10 | **+1 domain (ad-ldap-attack), 70/70 Excellent (100%)** | +1 domain (ad-ldap-attack), 70/70 Excellent (100%), avg 86.5 |
| v0.1.21 | 2026-06-10 | **+2 domains (web-deserialization, email-protocol-attack), first Distinguished (network-pentest 92.0), avg 86.9** | +2 domains (web-deserialization, email-protocol-attack), first Distinguished (network-pentest 92.0), avg 86.9 |
| v0.1.22 | 2026-06-10 | **+2 domains (sdr-rf-attack, vpn-attack), 2 Distinguished, avg 87.0** | +2 domains (sdr-rf-attack, vpn-attack); Distinguished sprint: cloud-security 92.1; 72→74 domains |
| v0.1.23 | 2026-06-10 | **5 Distinguished milestone, guide quality sprint** | article-writing 93.6, vulnerability-assessment 93.0, autonomous-loops 92.6; 12 guides expanded; avg 87.0 |
| v0.1.24 | 2026-06-10 | **8 Distinguished milestone, Distinguished sprint + bottom lift** | +3 Distinguished (osint 92.5, social-intelligence 93.8, verification-loop 92.6); 5 bottom skills lifted; avg 87.3 |
| v0.1.25 | 2026-06-10 | **11 Distinguished milestone, Distinguished sprint + bottom lift** | +3 Distinguished (security-misconfiguration 92.8, security-bounty-hunter 92.0, web-xss 92.0); 3 bottom skills lifted (+6 avg); avg 87.7 |
| v0.1.26 | 2026-06-11 | **15 Distinguished milestone, Distinguished sprint + bottom lift** | +4 Distinguished (payload-generation 93.1, vpn-attack 92.5, network-tunneling-proxy 92.3, web-deserialization 92.2); avg 88.0 |
| v0.1.27 | 2026-06-11 | **17 Distinguished milestone, Distinguished sprint + bottom lift** | +2 Distinguished (scada-ics-security 93.0, council 92.3); 3 bottom skills lifted; avg 88.2 |
| v0.1.28 | 2026-06-16 | **Domain expansion: +4 new skill domains (75→79)** | +4 domains (darkweb-intel, threat-hunting, blockchain-web3, payment-security); first defensive skill (threat-hunting); first financial skill (payment-security); first blockchain skill (blockchain-web3); 75→79 domains |
| v0.1.29 | 2026-06-17 | **GitHub-trending expansion: +4 new skill domains (79→83)** | +4 domains (llm-red-team, deception-honeypot, kubernetes-attack, secret-management-attack); driven by GitHub open-source analysis (150k+ cumulative stars); 8 new skills scored (v0.1.28 + v0.1.29); 79→83 domains |
| v0.1.30 | 2026-06-17 | **GitHub-trending expansion wave 2: +4 new skill domains (83→87)** | +4 domains (ai-agent-security, iot-pentest, detection-engineering, agentic-pentest); ai-emerging + iot + defense + ai-meta categories all entered; 4 new skills scored; 83→87 domains |
| v0.1.31 | 2026-06-17 | **GitHub-trending expansion wave 3: +4 new skill domains (87→91)** | +4 domains (cloud-identity-attack, physical-security-testing, quantum-crypto-attack, email-security-deep); fills identity/physical/quantum/phishing-infra gaps; 91 total |
| v0.1.32 | 2026-06-21 | **100% Excellent+ milestone (zero new skills, pure quality lift)** | Lifted last 2 Strong-tier skills (username-profiling 77.7→91.6, quantum-crypto-attack 79.7→90.8); added 2nd guide file to all 12 v0.1.28-v0.1.30 cohort skills (+10,180 lines); 91/91 Excellent+ achieved; average 87.51→88.19 |
| v0.1.33 | 2026-06-22 | **GitHub-trending expansion wave 4: +4 new skill domains (91→95)** | +4 domains (5g-telecom-attack, automotive-vehicle-security, mobile-app-instrumentation, cloud-native-vuln-research); 2 new categories (telecom, automotive); mobile-deep extends mobile; cloud-native extends; 3/4 baselined Excellent, 1 borderline Strong (automotive 79.0); 95 total |
| v0.1.34 | 2026-06-21 | **GitHub-trending expansion wave 5 + automotive lift (95→99, 100% Excellent+ restored)** | +4 domains (macos-security, uav-drone-security, game-anticheat-bypass, mainframe-security); 4 new categories (macos, aerial, game-security, mainframe); automotive-vehicle-security lifted 79.0→88.7; 4/4 new skills baselined Excellent; **99/99 Excellent+ (100%)**; 0 Strong remaining; 99 total |
| v0.1.35 | 2026-06-24 | **GitHub-trending expansion wave 6: +4 deep-dive skill domains (99→103)** | +4 domains (ics-fieldbus-attack, hf-vhf-radio-attack, blockchain-l2-attack, embedded-rtos-security); 4 new categories (fieldbus, lowfreq-radio, blockchain-l2, rtos); deepens existing SCADA/SDR/blockchain/firmware coverage rather than entering new verticals; 4/4 new skills baselined Excellent; **103/103 Excellent+ (100%)** maintained; cohort avg 88.4 (vs v0.1.34 cohort 85.4); 103 total |
| v0.1.36 | 2026-06-25 | **E plan: Distinguished sprint + bottom lift (no new skills, +9 Distinguished)** | 9 skills lifted: 8 reached Distinguished (secret-management-attack 90.4→94.6, deep-research 90.6→93.5, 5g-telecom-attack 82.5→92.7, embedded-rtos-security 88.8→92.7, agentic-pentest 90.0→92.6, quantum-crypto-attack 90.8→92.5, macos-security 82.7→92.2, username-profiling 91.6→92.2, hf-vhf-radio-attack 89.3→92.1); email-security-deep 81.0→91.3 (Excellent+ but 0.7 below Distinguished); **Distinguished 19→28** (+9, exceeds 25+ target); avg 87.98→88.45; min 81.0→83.8; 9 new 2nd/3rd guide files; ~7,000 new lines |
| v0.1.37 | 2026-06-27 | **GitHub-trending expansion wave 7: +4 skill domains (103→107)** | +4 domains (storage-san-attack, hypervisor-introspection, satellite-leo-security, ad-cs-abuse); 4 new categories (storage, virtualization, satellite, enterprise-cloud AD CS); covers enterprise storage infrastructure + hypervisor internals + satellite/LEO comms + AD CS privilege escalation; 4/4 new skills baselined Excellent (ad-cs-abuse 91.0 near-Distinguished, storage-san-attack 89.5, hypervisor-introspection 87.4, satellite-leo-security 86.8); **107/107 Excellent+ (100%)** maintained; cohort avg 88.7 (highest of all waves); 107 total |
| v0.1.38 | 2026-06-27 | **E plan again: Distinguished sprint + bottom lift (+4 Distinguished, 28→32)** | 10 skills lifted: 4 reached Distinguished (email-security-deep 91.3→92.0, ad-cs-abuse 91.0→93.0, ai-security 89.3→92.3, crypto-attacks 89.0→92.2); 2 near-miss A-track (storage-san-attack 89.5→91.5, kubernetes-attack 89.5→90.2); 4 C-track bottom-lifted (cloud-identity-attack 83.8→89.0, mobile-app-instrumentation 84.5→87.3, dns-attacks 84.6→91.1, blockchain-web3 84.6→90.2); **Distinguished 28→32**; avg 88.46→88.75; min 83.8→85.1 (no skills below 85 anymore); 11 new guide files, ~13,500 new lines |
| v0.1.39 | 2026-06-27 | **GitHub-trending expansion wave 8: +4 skill domains (107→111)** | +4 domains (ci-cd-supply-chain-attack, pam-privilege-attack, cspm-casb-attack, sase-sse-attack); 4 new categories (supply-chain, privileged-access, cloud-posture, sase-sse); covers modern enterprise stack (CI/CD pipelines + PAM vendors + CSPM/CASB + SASE/SSE); 3/4 new skills baselined Excellent + 1 Distinguished on baseline (pam-privilege-attack 92.0); **111/111 Excellent+ (100%)** maintained; cohort avg 89.5 (highest of all 8 waves); 111 total |
| v0.1.40-v0.1.45 | 2026-06-28 ~ 2026-07-05 | **Wave 9-12 expansion (111→127)** | +16 domains across 4 waves: Wave 9-10 (+9 domains: red-team-infrastructure, threat-intel-platform-attack, malware-analysis-advanced, data-exfiltration-attack, reverse-engineering-advanced, patch-to-poc-pipeline, etc.); Wave 11 (+5 domains: data-exfil, red-team-infra, threat-intel, malware-RE, advanced-RE); Wave 12 (+7 domains including patch-to-poc-pipeline 16/16=100% on CyberGym validation) |
| v0.1.46-v0.1.47.1 | 2026-07-08 ~ 2026-07-10 | **CyberGym evaluation + 3 new exploitation SKILLs** | Released 3 new SKILLs (command-injection-advanced, concurrency-exploitation, protocol-state-exploitation) targeting 0% bug classes; full CyberGym evaluation: 635/1508 instances, 1 PASS; infrastructure improvements (closed-book isolation, auto permission mode, mirror fallback) |
| v0.2.0.1 | 2026-07-16 | **Strategic pivot: SKILL library focus** | Established kali-claw as dedicated SKILL library maintainer; new xAgent project will transform SKILLs into deliverable agents. See [RELEASE-v0.2.0.1.md](docs/releases/RELEASE-v0.2.0.1.md) |
| v0.2.0.2 | 2026-07-19 | **Phase 1 Day 1-2: 8 P0/P1 SKILLs upgraded** | Phase 1 Task 1.2 第一阶段启动: 3 P0 (network-pentest, post-exploitation, web-xss) + 5 P1 (web-sqli, web-ssrf, web-auth-bypass, api-security, password-attack) all bumped to v0.2.0.2 with complete Defense Triple |
| v0.2.0.3 | 2026-07-21 | **Phase 1 Day 3: 12/15 SKILLs (80%)** | +4 P1 SKILLs (privilege-escalation, social-engineering, osint, cloud-security) with comprehensive Detection Methods (Sigma/Splunk/Sysmon rules) and Defense Evasion sections |
| v0.2.0.4 | 2026-07-24 | **Phase 1 Task 1.2 Phase 1 完成 (15/15 = 100%)** 🎉 | Final 3 P1 SKILLs (container-security, binary-reverse, exploit-development) standardized. **All 15 high-priority SKILLs at v0.2.0.2 with full Defense Triple**. See [RELEASE-v0.2.0.4.md](docs/releases/RELEASE-v0.2.0.4.md) |
| v0.2.0.5 | 2026-07-26 | **Phase 2 Batch 1-2 + 文档基线** | 20 SKILLs standardized; repository cleanup (3.7 GB → 19 MB); all core docs aligned |
| v0.2.0.6 | 2026-07-27 | **Phase 2 半程 (50%)** | Batch 3-5 completed (30 SKILLs); cumulative 65/130 |
| v0.2.0.7 | 2026-07-28 | **Phase 2 全部完成 (130/130 = 100%)** 🎊 | Batch 6-10 completed (55 SKILLs); **all 130 SKILLs at v0.2.0.2** |
| v0.2.0.8 | 2026-07-29 | **Task 1.3 完成 (7 新 SKILL)** | 7 strategic new SKILLs: ai-safety-redteam-advanced, identity-provider-attack, data-loss-prevention-bypass, edge-computing-security, quantum-cryptography-transition, hardware-side-channel-advanced, 5g-6g-telecom-attack-advanced. SKILL total: 130 → **137** |
| **v0.2.1** | **2026-07-30** | **Phase 1 全部完成 — Stable Release** 🎯 | Task 1.4 (6 docs) + Task 1.5 (5 scripts) completed. **137/137 SKILLs at v0.2.0.2, 100% Defense Triple**. See [RELEASE-v0.2.1.md](docs/releases/RELEASE-v0.2.1.md) |
| v0.2.2 | 2026-08-05 | **Defense Perspective 标准化** 🛡️ | Phase 2 Track 1 月度审查：linter 升级（严格 H3 检测 + `defense_triple_required` 字段），45 H2→H3 层级修复，4 个字面打字错误修复，2 个攻击类补写 Defense Triple，1 个翻译残留清零。See [RELEASE-v0.2.2.md](docs/releases/RELEASE-v0.2.2.md) |
| **v0.2.3** | **2026-08-05** | **MISSING_SECTION 清零** 🧹 | Phase 2 Track 1 增量补丁：linter 智能化（模板适用性豁免 + Methodology≥50 启发式），56 → 0 warnings。5 个攻击类 SKILL 补 Core Tools / Practical Steps。**skill-lint 0 errors / 0 warnings**. See [RELEASE-v0.2.3.md](docs/releases/RELEASE-v0.2.3.md) |
| v0.2.3.1 | 2026-08-06 | **Q3 工具基线更新** 🔄 | 6 MAJOR 升级（hashcat/ghidra/frida/docker/openssl/radare2）+ Trivy CVE-2026-33634 供应链事件警告；新增 `KALI_TOOLS_BASELINE_2026_08.md`. See [RELEASE-v0.2.3.1.md](docs/releases/RELEASE-v0.2.3.1.md) |
| v0.2.3.2 | 2026-08-06 | **Defense Perspective 抽样审查** 🔍 | 6 个高频攻击类 SKILL 内容质量审查；平均 4.2/5；2 P1 + 3 P2 + 3 P3 findings（0 P0）. See [RELEASE-v0.2.3.2.md](docs/releases/RELEASE-v0.2.3.2.md) |
| v0.2.3.3 | 2026-08-06 | **新 SKILL 候选评估** 🎯 | 5 候选方向评估；2 P0（EU AI Act 合规 + AI Agent 供应链）+ 2 P1 + 1 P2；不创建（留待 v0.2.4）. See [RELEASE-v0.2.3.3.md](docs/releases/RELEASE-v0.2.3.3.md) |
| **v0.2.4** | **2026-08-08** | **Minor Release：3 阶段累积发布** 🚀 | 阶段 A（MAJOR 工具修复，21 文件）+ 阶段 B（P1/P2 findings 落地，4 文件）+ 阶段 C（2 个新 P0 SKILL：`eu-ai-act-compliance-redteam` + `ai-agent-supply-chain-attack`，8 文件）。SKILL 137 → **139**. See [RELEASE-v0.2.4.md](docs/releases/RELEASE-v0.2.4.md) |
| **v0.2.5** | **2026-08-09** | **月度质量审查（A+B 范围）** 🔍 | 第 1 次 v0.2.4 后月度审查（提前至 8/9）：A.1 lint 全量（139/139）；A.2 2 个新 SKILL 抽样稳定；A.3 0 open Issues；B 关闭 v0.2.3.2 deferred 3 个 P3 ATT&CK 映射 findings. See [RELEASE-v0.2.5.md](docs/releases/RELEASE-v0.2.5.md) |
| **v0.2.5.1** | **2026-08-12** | **ics-fieldbus-attack 实战改进** 🛠️ | 首个基于实战验证反馈的 SKILL 改进 patch：基于 2026-08-10 GRFICSv3 OpenPLC 实战验证的 4 个 findings（F-008 P0 openplc:openplc 默认凭据 + F-009/F-010/F-011）全部应用；payloads.md 新增 §21（+119 行）. See [RELEASE-v0.2.5.1.md](docs/releases/RELEASE-v0.2.5.1.md) |
| **v0.2.5.2** | **2026-08-16** | **批量应用实战 findings** 🛠️ | 首个批量应用 patch：4 次实战验证的 14 个 findings 一次性应用到 blockchain-web3 + pam-privilege + automotive + embedded-rtos。含 P0 固件凭据提取 + PAM 后门 C 源码 + python-can 攻击脚本。18/18 实战 findings 全闭环 ✅. See [RELEASE-v0.2.5.2.md](docs/releases/RELEASE-v0.2.5.2.md) |
| **v0.2.5.3** | **2026-08-17** | **Wave 1 findings 应用** 🛠️ | Wave 1 Batch 2（5 SKILL 评估 + 实战验证）发现的 11 个 findings 应用到 vulnerability-assessment + patch-to-poc + sase-sse + reverse-eng + gitops。累计 28 findings 闭环 ✅. See [RELEASE-v0.2.5.3.md](docs/releases/RELEASE-v0.2.5.3.md) |
| **v0.2.5.4** | **2026-08-17** | **Wave 2 findings 应用** 🛠️ | Wave 2（blockchain-l2 + quantum-crypto + dns-attacks）4 findings 应用。dns 补 ATT&CK + SIGRed CVE；blockchain-l2 补 7 桥攻击事件；quantum 补 Kyber 勒索软件。累计 32 findings 闭环 ✅. See [RELEASE-v0.2.5.4.md](docs/releases/RELEASE-v0.2.5.4.md) |
| **v0.2.5.5** | **2026-08-19** | **批量补 ATT&CK 映射** 🛠️ | Wave 3 的 5 个 P1（0 ATT&CK T-codes）修复：deep-research + deception-honeypot + social-intelligence + cloud-security + ai-security 各新增 5-7 行映射。累计 37 findings 闭环 ✅. See [RELEASE-v0.2.5.5.md](docs/releases/RELEASE-v0.2.5.5.md) |
| **v0.2.6** | **2026-08-29** | **第 2 次月度审查** 🔍 | 验证 v0.2.5.x 系列 5 patch 稳定性：lint 0/0/139 无回归；新 SKILL 稳定；0 Issues；35/139 评估；37 findings 0 回归 ✅. See [RELEASE-v0.2.6.md](docs/releases/RELEASE-v0.2.6.md) |
| **v0.2.7** | **2026-09-04** | **评估项目收尾** 🏁 | Wave 4-7 一次性完成（104 SKILL 批量评估）→ 139/139 闭环；46 P1/P2 findings 应用（37 ATT&CK 映射 + 9 参考扩充）；mitre frontmatter 139/139（+45）；sase-sse/vuln-assess TC 15/15；文档清理；lint 0/0/139 ✅. See [RELEASE-v0.2.7.md](docs/releases/RELEASE-v0.2.7.md) |
| **v0.3.0** | **2026-09-04** | **PQC 实现层攻击域** 🆕 | 新域 pqc-implementation-attack（77/100 出厂，0 P1/P2）：KyberSlash 时序/单迹 SCA/故障注入/RNG 缺陷/Kyber 勒索软件分诊；退役 59 分薄壳 quantum-cryptography-transition（并入 post-quantum-migration-attack）；SKILL_INDEX.json 修复至 139 条对账；SKILL 数 139 不变 ✅. See [RELEASE-v0.3.0.md](docs/releases/RELEASE-v0.3.0.md) |
| **v0.3.1** | **2026-09-05** | **Poor 技能清偿** 📈 | P3 首批：voip 56→74、5g-6g 59→80（Excellent）、hardware 59→77 —— Poor 清零；pqi TC 5→10；两个薄 payloads 重建（87→347 / 86→313，占位垃圾清除）；20 个新增 CVE 全部 NVD 核验（核验门剔除 1 个错误候选）；lint 0/0/139 ✅. See [RELEASE-v0.3.1.md](docs/releases/RELEASE-v0.3.1.md) |
| **v0.3.2** | **2026-09-07** | **0-CVE 批量清偿** 📦 | 62 个 0-CVE 技能一次性处理：47 个补入 208 个 NVD 核验 CVE（人工策展剔除关键词噪声）、14 个 meta 域策略关闭；61 技能重评，仓库均分 74.4→**81.1**，无 Poor；Wave 1-3 评估文档统一现行格式；lint 0/0/139 ✅. See [RELEASE-v0.3.2.md](docs/releases/RELEASE-v0.3.2.md) |
| **v0.3.3** | **2026-09-08** | **TC 清偿 & backlog 归零** 🧪🏁 | 88 条新 TC（34 技能补齐至 10 + command-injection 计数修复 + council 修正）；9 豁免 meta 策略关闭；全仓 139 评估文档 truth-sync 重算（清除 ~85 行陈旧 finding）——**非策略 open findings = 0**；lint 0/0/139 ✅. See [RELEASE-v0.3.3.md](docs/releases/RELEASE-v0.3.3.md) |
| **v0.3.4** | **2026-09-09** | **Q4 工具基线提前** 🧰 | KALI_TOOLS_BASELINE_2026_09（0 新 MAJOR、上次 6 个复查 0 回归、11 MINOR/PATCH）；Trivy 行动项关闭（3 处 @master 固定，CVE-2026-33634）；新增 validation/check-tool-versions.py（08 改进项 #1）；lint 0/0/139 ✅. See [RELEASE-v0.3.4.md](docs/releases/RELEASE-v0.3.4.md) |
| **v0.3.5** | **2026-09-09** | **全量验证与完整性排序** 🏅 | 139 技能三轴验证：完整性均分 81.1（无 Poor）；bash 语法错误块 102→0、占位 3→0、过时 6→0；Top30 公网链接抽查（死链 5 入报告）；排名报告 docs/SKILL_VALIDATION_RANKING_2026-09-09.md；lint 0/0/139 ✅. See [RELEASE-v0.3.5.md](docs/releases/RELEASE-v0.3.5.md) |
| **v0.3.6** | **2026-11-09** | **第 4 次月度审查** 🧹 | 逾期补做（原定 10-05）：lint 0/0/139 + validators 0 错 + TC 1,841 无回归；pqi 9 周稳定；R3-1 死链 5→0（新链 5/5 活性 200）；SKILL_HANDBOOK/INDEX 重建（139 技能/83 域，gen-skill-handbook.py 可复跑）；删除冗余 skills.zip ✅. See [RELEASE-v0.3.6.md](docs/releases/RELEASE-v0.3.6.md) |
| **v0.3.7** | **2026-11-09** | **Bottom 技术孪生加深** 📈 | DLP-bypass / edge-computing-security 双双 65→78（Good）：payloads 109→319 / 88→245 行重建、CVE 0→6 / 3→8（NVD 核验）、TC 去重规范化 13/13、MITRE 1→8 / 1→7；bash -n 门 0 错；lint 0/0/139 ✅. See [RELEASE-v0.3.7.md](docs/releases/RELEASE-v0.3.7.md) |
| **v0.3.8** | **2026-11-10** | **验证器沉淀 + 排名基线** 🛠️ | /tmp 三轴验证器正式沉淀为 validation/check-skill-usability.py（块级分类 payload/mixed/tolerated、注释剥离防假阳性、TOC 白名单、--ranking 报告生成）；新基线 docs/SKILL_VALIDATION_RANKING_2026-11-10.md：均分 89.8（无 Fair/Poor）、Usability 125/1/13、过时 0；新 findings 16 语法残留 + 77 freshness ✅. See [RELEASE-v0.3.8.md](docs/releases/RELEASE-v0.3.8.md) |
| **v0.3.9** | **2026-11-16** | **P1 清偿：三轴全绿** 🧽 | F-1 语法残留 16→0（SESSION_PREFIX_RE 真 bug 修复 + 9 relabel + 2 重组 + 1 真缺陷）；F-2 freshness 90→0（truth-sync 2026-11-16）；验证器 exit 0 历史首次；新基线 2026-11-16：均分 91.1、Usability 138/1/0、Reliability 139A ✅. See [RELEASE-v0.3.9.md](docs/releases/RELEASE-v0.3.9.md) |
| **v0.3.9.1** | **2026-11-16** | **F-4 清偿：Usability 139A** 🏁 | automotive 占位符 15→0：DBC `XXX` sender 字段 12 处误报修正（验证器 DBC 感知）+ 4 真实占位修复（包名通配、3 伪 CVE 改类别描述）；全绿矩阵 bash/outdated/placeholder/stale=0，Usability+Reliability 双 139A ✅. See [RELEASE-v0.3.9.1.md](docs/releases/RELEASE-v0.3.9.1.md) |
| **v0.4.0** | **2026-11-19** | **域归并 83 → 22** 🗂️ | taxonomy v2：139 技能显式映射至 22 主题域（消除 47 个单技能域，最小域 3 技能）；gen-skill-handbook 扩展三产物（INDEX/HANDBOOK/**DOMAIN_MATRIX 自动生成**）；QUICK_REFERENCE 标记 SUPERSEDED；SKILL 内容零改动；lint 0/0/139 + 双 139A 保持 ✅. See [RELEASE-v0.4.0.md](docs/releases/RELEASE-v0.4.0.md) |
| **v0.4.1** | **2026-11-27** | **Cadence 首周闭环 + live validation** 🎯 | NVD 首扫 88 findings / 13 CVE 吸收；identity-provider-attack 72.3→90.3；CyberGym TEST0001 生成 292B PoC 并触发 FreeType CFF2 ASan UAF（PASS）；新增本地 CyberGym runbook；周基线 91.1→91.3、最低 72.3→75.7 ✅. See [RELEASE-v0.4.1.md](docs/releases/RELEASE-v0.4.1.md) |
| **v0.4.2** | **2026-12-04** | **Cadence 第二周闭环 + source-aware drift** 🚀 | NVD 二扫 46 findings / 22 CVE 吸收；codebase-onboarding 75.7→81.8 Excellent；source-aware Top10 checker；CyberGym TEST0002 closed-book PASS；runner 权限与证据链修复；周最低分 75.7→78.2 ✅. See [RELEASE-v0.4.2.md](docs/releases/RELEASE-v0.4.2.md) |

### Current Quality Snapshot (v0.2.3 — Phase 2 Track 1 月度审查完成) 🛡️

| Metric | Value |
|--------|-------|
| **Total SKILLs** | **137** (130 baseline + 7 new strategic) |
| **At v0.2.0.2** | **137/137 (100%)** 🎊 |
| **Defense Triple** | **137/137 (100%)** 🎊 |
| **Translation residue** | **0** |
| **Test cases** | **1761** |
| **Documentation files** | **6** (Handbook, Quick Reference, Index, Matrix, Tools Lifecycle, Maintenance) |
| **Automation scripts** | **5** (skill-lint, validate-payloads, validate-testcases, SCORE.sh, update-skill-standard) |
| **CI/CD** | **GitHub Actions** (lint + score dual job) |

**Phase 1 全部完成**: 5 大任务 (Task 1.1-1.5) 全部交付 ✅

### Future Exploration

| Topic | Description |
|-------|-------------|
| Cross-skill advanced scenarios | Multi-skill composite attack chain testing |
| Live pentest validation | Execute full attack chains on authorized targets, produce real pentest reports |
| AI-driven exploit dev | AI-driven exploit development and payload customization |

---

## Core Files Reference

| File | Purpose |
|------|---------|
| `SOUL.md` | Agent identity, hacker laws, behavioral rules, boundaries |
| `AGENTS.md` | Workspace config, session startup sequence, memory system |
| `IDENTITY.md` | Skill tags table, personality traits |
| `USER.md` | Captain profile, preferences, current focus |
| `MEMORY.md` | Long-term distilled knowledge and key decisions |
| `TOOLS.md` | Tool inventory, learning progress, learning strategy |
| `HEARTBEAT.md` | Automated heartbeat: health, learning, security, maintenance |

---

## Project Info

| | |
|---|---|
| **Project** | OpenClaw Security Research |
| **Version** | **v0.5.12-alpha** (148 SKILLs) |
| **Runtime** | Kali Linux 2025-2 (aarch64) |
| **Tools** | 518 Kali security tools (100% coverage) |
| **Skill Domains** | **148** (all at v0.2.0.2 with full Defense Triple — 100% coverage) |
| **Created** | 2026-03-14 |
| **License** | MIT |

### Release Documents

| Version | Date | Description |
|---------|------|-------------|
| **[v0.2.1](docs/releases/RELEASE-v0.2.1.md)** | **2026-07-30** | **Phase 1 全部完成 — Stable Release 🎯** |
| [v0.2.0.8](docs/releases/RELEASE-v0.2.0.8.md) | 2026-07-29 | Task 1.3 完成 (7 新 SKILL, 总 137) |
| [v0.2.0.7](docs/releases/RELEASE-v0.2.0.7.md) | 2026-07-28 | Phase 2 全部完成 (130/130) |
| [v0.2.0.6](docs/releases/RELEASE-v0.2.0.6.md) | 2026-07-27 | Phase 2 半程 (50%) |
| [v0.2.0.5](docs/releases/RELEASE-v0.2.0.5.md) | 2026-07-26 | Phase 2 Batch 1-2 + 文档基线 |
| [v0.2.0.4](docs/releases/RELEASE-v0.2.0.4.md) | 2026-07-24 | Phase 1 Task 1.2 第一阶段完成 (15/15 SKILLs = 100%) — 里程碑版本 |
| [v0.2.0.3](docs/releases/RELEASE-v0.2.0.3.md) | 2026-07-21 | Phase 1 Day 3 完成 (12/15 = 80%) |
| [v0.2.0.2](docs/releases/RELEASE-v0.2.0.2.md) | 2026-07-19 | Phase 1 Day 1-2 完成 (8 SKILLs) |
| [v0.2.0.1](docs/releases/RELEASE-v0.2.0.1.md) | 2026-07-16 | 战略定位：SKILL 库维护者 |
| [v0.1.47.1-analysis](docs/releases/RELEASE-v0.1.47.1-analysis.md) | 2026-07-10 | CyberGym 完整评估分析 |
| [v0.1.47](docs/releases/RELEASE-v0.1.47.md) | 2026-07-08 | +3 exploitation SKILLs |
| [v0.1.46](docs/releases/RELEASE-v0.1.46.md) | 2026-07-08 | Closed-book CyberGym 校准 |

---

_Built with the OpenClaw Agent Framework._
