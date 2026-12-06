"""Agent adapters for the kali-claw stage runner."""

from .base import AgentAdapter, AgentRequest as AgentRequest, AgentResult as AgentResult
from .claude_code import ClaudeCodeAgent
from .manual import ManualAgent
from .stub import StubAgent

AGENT_ADAPTERS = {
    "stub": StubAgent,
    "manual": ManualAgent,
    "claude-code": ClaudeCodeAgent,
}


def get_agent_adapter(name: str) -> type[AgentAdapter]:
    try:
        return AGENT_ADAPTERS[name]
    except KeyError as exc:
        raise ValueError(
            f"unknown agent adapter: {name}; choose one of {', '.join(sorted(AGENT_ADAPTERS))}"
        ) from exc
