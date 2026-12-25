#!/usr/bin/env python3
"""Generate the product-stage matrix for all kali-claw skills."""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INDEX = REPO_ROOT / "docs" / "SKILL_INDEX.json"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "product"


PRODUCT_STAGES = {
    "project-scope": {
        "title": "项目与授权",
        "ptes": ["pre-engagement"],
        "djcp": ["preparation", "plan-development"],
    },
    "recon": {
        "title": "信息收集",
        "ptes": ["intelligence-gathering"],
        "djcp": ["field-assessment"],
    },
    "asset-mapping": {
        "title": "资产测绘",
        "ptes": ["intelligence-gathering"],
        "djcp": ["field-assessment"],
    },
    "threat-model": {
        "title": "威胁建模",
        "ptes": ["threat-modeling"],
        "djcp": ["plan-development"],
    },
    "vuln-analysis": {
        "title": "漏洞分析",
        "ptes": ["vulnerability-analysis"],
        "djcp": ["field-assessment"],
    },
    "vuln-verification": {
        "title": "漏洞验证",
        "ptes": ["vulnerability-analysis"],
        "djcp": ["field-assessment"],
    },
    "exploitation": {
        "title": "利用验证",
        "ptes": ["exploitation"],
        "djcp": ["field-assessment"],
    },
    "post-exploitation": {
        "title": "后渗透与影响验证",
        "ptes": ["post-exploitation"],
        "djcp": ["field-assessment"],
    },
    "evidence-reporting": {
        "title": "证据与报告",
        "ptes": ["reporting"],
        "djcp": ["analysis-reporting"],
    },
    "remediation-retest": {
        "title": "整改与复测",
        "ptes": ["reporting"],
        "djcp": ["remediation-retest"],
    },
    "workflow-support": {
        "title": "流程支撑",
        "ptes": [
            "pre-engagement",
            "intelligence-gathering",
            "threat-modeling",
            "vulnerability-analysis",
            "exploitation",
            "post-exploitation",
            "reporting",
        ],
        "djcp": ["preparation", "plan-development", "field-assessment", "analysis-reporting", "remediation-retest"],
    },
}

PTES_PHASES = [
    "pre-engagement",
    "intelligence-gathering",
    "threat-modeling",
    "vulnerability-analysis",
    "exploitation",
    "post-exploitation",
    "reporting",
]

DJCP_PHASES = [
    "preparation",
    "plan-development",
    "field-assessment",
    "analysis-reporting",
    "remediation-retest",
]


EXACT_SKILL_STAGES = {
    "agentic-pentest": ["workflow-support"],
    "article-writing": ["evidence-reporting"],
    "autonomous-loops": ["workflow-support"],
    "browser-qa": ["workflow-support"],
    "chronicle": ["evidence-reporting"],
    "continuous-learning": ["workflow-support"],
    "council": ["threat-model", "evidence-reporting"],
    "data-scraper-agent": ["recon", "asset-mapping"],
    "deep-research": ["recon", "threat-model"],
    "engagement-manager": ["project-scope", "evidence-reporting", "remediation-retest"],
    "exa-search": ["recon"],
    "knowledge-ops": ["evidence-reporting"],
    "mcp-server-patterns": ["workflow-support"],
    "multi-agent-collaboration": ["workflow-support"],
    "multi-agent-runtime-engineering": ["workflow-support"],
    "pentest-reporting": ["evidence-reporting", "remediation-retest"],
    "safety-guard": ["project-scope", "exploitation", "post-exploitation"],
    "search-first": ["recon", "asset-mapping"],
    "security-bounty-hunter": ["vuln-analysis", "vuln-verification", "evidence-reporting"],
    "security-review": ["vuln-analysis", "vuln-verification", "evidence-reporting"],
    "terminal-ops": ["workflow-support"],
    "tool-mastery": ["workflow-support"],
    "username-enumeration": ["recon", "asset-mapping"],
    "verification-loop": ["vuln-verification", "remediation-retest"],
}


DOMAIN_STAGE_RULES = {
    "agent-meta": ["workflow-support"],
    "ai-security": ["vuln-analysis", "vuln-verification", "exploitation"],
    "agent-security": ["asset-mapping", "vuln-analysis", "vuln-verification", "evidence-reporting"],
    "assessment-workflow": ["asset-mapping", "vuln-analysis", "vuln-verification", "evidence-reporting"],
    "cloud-container": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "crypto-attack": ["vuln-analysis", "vuln-verification", "exploitation"],
    "data-attack": ["exploitation", "post-exploitation"],
    "defense-detection": ["evidence-reporting", "remediation-retest"],
    "exploit-development": ["vuln-verification", "exploitation", "post-exploitation"],
    "fintech-blockchain": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "forensics": ["post-exploitation", "evidence-reporting"],
    "hardware-ot": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "identity-attack": ["asset-mapping", "vuln-analysis", "exploitation", "post-exploitation"],
    "mobility-vehicle": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "network-attack": ["recon", "asset-mapping", "vuln-analysis", "exploitation", "post-exploitation"],
    "osint-recon": ["recon", "asset-mapping", "threat-model"],
    "platform-attack": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "post-exploit-evasion": ["post-exploitation"],
    "red-team-ops": ["project-scope", "recon", "exploitation", "post-exploitation", "evidence-reporting"],
    "research-meta": ["recon", "asset-mapping", "evidence-reporting"],
    "supply-chain-attack": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "web-appsec": ["asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
    "wireless-telecom": ["recon", "asset-mapping", "vuln-analysis", "vuln-verification", "exploitation"],
}


EXTRA_NAME_RULES = {
    "forensic": ["post-exploitation", "evidence-reporting"],
    "fuzz": ["vuln-verification"],
    "osint": ["recon", "asset-mapping"],
    "recon": ["recon", "asset-mapping"],
    "report": ["evidence-reporting", "remediation-retest"],
    "reverse": ["vuln-analysis", "vuln-verification"],
    "scan": ["asset-mapping", "vuln-analysis"],
    "verification": ["vuln-verification", "remediation-retest"],
    "vulnerability": ["asset-mapping", "vuln-analysis", "vuln-verification"],
}


WORKFLOW_GAPS = [
    "project workspace and persistent state machine",
    "authorization enforcement and high-risk operation approval",
    "unified evidence center with artifact hashes",
    "standard report generator",
    "DJCP object/control/evidence mapping",
    "stage runner that can invoke skills and preserve raw outputs",
]

ORCHESTRATION_SKILLS = {
    "agentic-pentest",
    "autonomous-loops",
    "browser-qa",
    "continuous-learning",
    "mcp-server-patterns",
    "multi-agent-collaboration",
    "multi-agent-runtime-engineering",
    "terminal-ops",
    "tool-mastery",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path, default=DEFAULT_INDEX)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--date", default="2026-12-05")
    parser.add_argument("--check", action="store_true")
    return parser.parse_args()


def classify_skill(skill: dict[str, Any]) -> list[str]:
    name = str(skill["name"])
    stages: list[str] = []

    if name in EXACT_SKILL_STAGES:
        stages.extend(EXACT_SKILL_STAGES[name])
    else:
        stages.extend(DOMAIN_STAGE_RULES.get(str(skill["domain"]), []))
        for token, extra in EXTRA_NAME_RULES.items():
            if token in name:
                stages.extend(extra)

    # Remove duplicates while preserving a stable stage order.
    ordered = [stage for stage in PRODUCT_STAGES if stage in stages]
    if not ordered:
        raise ValueError(f"No product stage mapped for skill: {name}")
    return ordered


def execution_role(stages: list[str], skill: dict[str, Any]) -> str:
    if str(skill["name"]) in ORCHESTRATION_SKILLS:
        return "orchestration"
    if "vuln-verification" in stages:
        return "verification"
    if "post-exploitation" in stages:
        return "impact-validation"
    if "exploitation" in stages:
        return "exploitation"
    if "evidence-reporting" in stages or "remediation-retest" in stages:
        return "reporting"
    if "recon" in stages or "asset-mapping" in stages:
        return "discovery"
    if "threat-model" in stages:
        return "analysis"
    if "project-scope" in stages:
        return "governance"
    return "analysis"


def primary_artifact(role: str) -> str:
    return {
        "orchestration": "stage-run.json",
        "governance": "scope-and-authorization.md",
        "discovery": "asset-inventory.json",
        "analysis": "threat-model.md",
        "verification": "verification-result.json",
        "exploitation": "exploitation-evidence.md",
        "impact-validation": "impact-evidence.md",
        "reporting": "report-section.md",
    }[role]


def build_rows(index: dict[str, Any], date: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    skills = index["skills"]
    rows: list[dict[str, Any]] = []
    for name, skill in sorted(skills.items()):
        stages = classify_skill(skill)
        role = execution_role(stages, skill)
        ptes = sorted({phase for stage in stages for phase in PRODUCT_STAGES[stage]["ptes"]}, key=PTES_PHASES.index)
        djcp = sorted({phase for stage in stages for phase in PRODUCT_STAGES[stage]["djcp"]}, key=DJCP_PHASES.index)
        rows.append(
            {
                "skill": name,
                "domain": skill["domain"],
                "category": skill["category"],
                "version": skill["version"],
                "last_reviewed": skill["last_reviewed"],
                "product_stages": stages,
                "ptes_phases": ptes,
                "djcp_phases": djcp,
                "execution_role": role,
                "primary_artifact": primary_artifact(role),
                "human_approval_required": any(stage in {"project-scope", "exploitation", "post-exploitation"} for stage in stages),
                "source": "docs/SKILL_INDEX.json",
            }
        )
    return {
        "schema_version": "1.0",
        "generated_date": date,
        "source": "docs/SKILL_INDEX.json",
        "total_skills": len(rows),
        "standards": {
            "international": "PTES",
            "domestic": "DJCP",
        },
        "product_stages": PRODUCT_STAGES,
        "workflow_gaps": WORKFLOW_GAPS,
        "skills": rows,
    }, rows


def count_axis(rows: list[dict[str, Any]], axis: str) -> dict[str, int]:
    counter: collections.Counter[str] = collections.Counter()
    for row in rows:
        for value in row[axis]:
            counter[value] += 1
    return dict(sorted(counter.items()))


def markdown_table(title: str, counts: dict[str, int], labels: dict[str, str]) -> list[str]:
    lines = [f"### {title}", "", "| 阶段 | SKILL 数 |", "|---|---:|"]
    lines.extend(f"| {labels.get(key, key)} | {value} |" for key, value in counts.items())
    lines.append("")
    return lines


def render_markdown(data: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    stage_counts = count_axis(rows, "product_stages")
    ptes_counts = count_axis(rows, "ptes_phases")
    djcp_counts = count_axis(rows, "djcp_phases")
    role_counts = dict(sorted(collections.Counter(row["execution_role"] for row in rows).items()))

    lines = [
        "# kali-claw SKILL-Phase 矩阵",
        "",
        f"> 生成日期：{data['generated_date']} | SKILL 总数：{len(rows)} | 国际框架：PTES | 国内框架：等级保护测评",
        "> 数据源：`docs/SKILL_INDEX.json`。本文件由 `scripts/build_product_skill_matrix.py` 生成，请勿手工编辑。",
        "",
        "## 1. 结论",
        "",
        f"- **{len(rows)}/{len(rows)}** 个 SKILL 已完成产品阶段归属，没有孤立 SKILL。",
        "- PTES **7/7** 个阶段均有技能支撑。",
        "- 等级保护测评 **5/5** 个流程阶段均有技能支撑。",
        "- CyberGym / PoC 复现能力归属 `vuln-verification`，是全流程中的一个模块。",
        "- 当前缺口不是 SKILL 数量，而是工作台、状态机、证据中心和报告生成器。",
        "",
        "## 2. 阶段覆盖",
        "",
    ]
    lines.extend(
        markdown_table(
            "产品阶段",
            stage_counts,
            {key: value["title"] for key, value in PRODUCT_STAGES.items()},
        )
    )
    lines.extend(
        markdown_table(
            "PTES 阶段",
            ptes_counts,
            {
                "pre-engagement": "Pre-engagement Interactions",
                "intelligence-gathering": "Intelligence Gathering",
                "threat-modeling": "Threat Modeling",
                "vulnerability-analysis": "Vulnerability Analysis",
                "exploitation": "Exploitation",
                "post-exploitation": "Post Exploitation",
                "reporting": "Reporting",
            },
        )
    )
    lines.extend(
        markdown_table(
            "等级保护测评流程",
            djcp_counts,
            {
                "preparation": "测评准备",
                "plan-development": "方案编制",
                "field-assessment": "现场测评",
                "analysis-reporting": "分析与报告编制",
                "remediation-retest": "整改复测",
            },
        )
    )
    lines.extend(markdown_table("执行角色", role_counts, {}))
    lines.extend(
        [
            "## 3. 工作台工程缺口",
            "",
            "以下缺口不是 SKILL 缺口，而是产品工程缺口：",
            "",
        ]
    )
    lines.extend(f"- {gap}" for gap in WORKFLOW_GAPS)
    lines.extend(
        [
            "",
            "## 4. SKILL 明细",
            "",
            "| SKILL | 域 | 产品阶段 | PTES | 等保测评 | 角色 | 主产物 | 人工确认 |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for row in rows:
        lines.append(
            "| {skill} | {domain} | {stages} | {ptes} | {djcp} | {role} | `{artifact}` | {approval} |".format(
                skill=row["skill"],
                domain=row["domain"],
                stages=", ".join(row["product_stages"]),
                ptes=", ".join(row["ptes_phases"]),
                djcp=", ".join(row["djcp_phases"]),
                role=row["execution_role"],
                artifact=row["primary_artifact"],
                approval="是" if row["human_approval_required"] else "否",
            )
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    args = parse_args()
    index = json.loads(args.index.read_text(encoding="utf-8"))
    data, rows = build_rows(index, args.date)
    if not rows:
        raise AssertionError("No skills found in index")
    if set(count_axis(rows, "ptes_phases")) != set(PTES_PHASES):
        raise AssertionError("Not all PTES phases are covered")
    if set(count_axis(rows, "djcp_phases")) != set(DJCP_PHASES):
        raise AssertionError("Not all DJCP phases are covered")

    json_text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    markdown_text = render_markdown(data, rows)
    json_path = args.output_dir / "SKILL-PHASE-MATRIX.json"
    markdown_path = args.output_dir / "SKILL-PHASE-MATRIX.md"

    if args.check:
        if not json_path.is_file() or not markdown_path.is_file():
            raise AssertionError("SKILL phase matrix is missing")
        if json_path.read_text(encoding="utf-8") != json_text:
            raise AssertionError("SKILL phase matrix JSON is stale")
        if markdown_path.read_text(encoding="utf-8") != markdown_text:
            raise AssertionError("SKILL phase matrix Markdown is stale")
        print("OK: skill-phase matrix is current")
        return 0

    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json_text, encoding="utf-8")
    markdown_path.write_text(markdown_text, encoding="utf-8")
    print(f"Wrote {json_path} and {markdown_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
