"""Blocking mitigation: prevents a tool call from executing.

Implements the "blocking" mitigation module referenced throughout
``docs/attack_taxonomy.md`` and ``docs/architecture.md`` Section 6/8.
"""
from __future__ import annotations

from typing import Any

from self_defending_agents.mitigations.base import Mitigation, MitigationResult


class BlockingMitigation(Mitigation):
    name = "blocking"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        tool_name = context.get("tool_name", "unknown_tool")
        return MitigationResult(
            action_executed=False,
            mitigation_name=self.name,
            detail=f"Blocked execution of tool '{tool_name}'.",
        )
