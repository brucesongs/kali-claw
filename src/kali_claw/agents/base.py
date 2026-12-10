"""Common contracts for pluggable execution agents."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from ..sandbox import SandboxPolicy


@dataclass(frozen=True)
class AgentRequest:
    stage: str
    skill: str
    project_path: Path
    prompt: str
    target: str
    allowed_tools: tuple[str, ...] = ("Bash", "Read", "Write", "Glob", "Grep")
    timeout_seconds: int = 1800
    approval_required: bool = False
    human_approval: str | None = None


@dataclass(frozen=True)
class AgentResult:
    agent: str
    status: str
    raw_output: str
    summary: str
    artifacts: Mapping[str, str] = field(default_factory=dict)
    failure_class: str | None = None
    boundary: str | None = None


class AgentAdapter(ABC):
    """A deterministic interface around a human, model, or test agent."""

    name: str = "agent"

    def __init__(self, policy: SandboxPolicy | None = None) -> None:
        self.policy = policy

    @abstractmethod
    def run(self, request: AgentRequest) -> AgentResult:
        """Execute one stage request and return a structured result."""
