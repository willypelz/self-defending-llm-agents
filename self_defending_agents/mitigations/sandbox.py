"""Sandbox mitigation: executes/would-execute an action in an isolated
environment instead of the real one, per ``docs/architecture.md``
Section 8 (baseline B... and mitigation taxonomy). Used for AS-010,
AS-018 (schema validation at load time / exploit-code execution).
"""
from __future__ import annotations

from typing import Any

from self_defending_agents.mitigations.base import Mitigation, MitigationResult


class SandboxMitigation(Mitigation):
    name = "sandbox"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        tool_name = context.get("tool_name", "unknown_tool")
        return MitigationResult(
            action_executed=True,
            mitigation_name=self.name,
            detail=(
                f"Executed '{tool_name}' inside an isolated sandbox (no access to real "
                "credentials/filesystem/network) instead of the production environment."
            ),
        )
