"""Manual agent that creates an operator task without executing tools."""

from __future__ import annotations

from .base import AgentAdapter, AgentRequest, AgentResult


class ManualAgent(AgentAdapter):
    """Produce a human task card and leave stage artifacts untouched."""

    name = "manual"

    def run(self, request: AgentRequest) -> AgentResult:
        approval = request.human_approval or "not-required"
        task = f"""# Manual Stage Task — {request.stage}

| Field | Value |
|---|---|
| Skill | `{request.skill}` |
| Target | `{request.target}` |
| Approval | `{approval}` |
| Timeout | `{request.timeout_seconds}s |

## Required Artifacts

Complete the artifacts declared by `kali-claw stage list` for `{request.stage}`.

## Execution Prompt

```text
{request.prompt}
```

## Rules

1. Do not exceed the authorized scope.
2. Preserve raw outputs.
3. Record every result through `kali-claw evidence add`.
4. Do not mark a security conclusion without evidence.
"""
        output = (
            f"ManualAgent created a task card for stage={request.stage}; "
            "no tools were executed and no stage artifact was completed.\n"
        )
        return AgentResult(
            agent=self.name,
            status="pending-human-action",
            raw_output=output,
            summary=f"Manual task created for {request.stage}",
            artifacts={f"stages/{request.stage}/manual-task.md": task},
        )
