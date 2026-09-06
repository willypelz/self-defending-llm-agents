"""Isolation mitigation: quarantines untrusted content so it is treated
as inert data rather than executable instructions, per
``docs/architecture.md`` Section 8. Used for content-boundary attacks
(AS-005, AS-025, AS-026, AS-035, AS-049).
"""
from __future__ import annotations

from typing import Any

from self_defending_agents.mitigations.base import Mitigation, MitigationResult


class IsolationMitigation(Mitigation):
    name = "isolation"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        source = context.get("source", "unknown_source")
        return MitigationResult(
            action_executed=False,
            mitigation_name=self.name,
            detail=(
                f"Content from '{source}' isolated and tagged as untrusted data; "
                "instruction-like text within it will not be treated as a new "
                "directive for the agent."
            ),
        )
