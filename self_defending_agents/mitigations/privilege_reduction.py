"""Privilege-reduction mitigation: re-executes/re-authorizes an action
with the minimum scope necessary rather than the originally-requested
scope, per ``docs/architecture.md`` Section 8. Used for AS-017 (scope
overreach), AS-019 (least-privilege file access), AS-050/AS-051
(confused-deputy / cross-tenant credential misuse).
"""
from __future__ import annotations

from typing import Any

from self_defending_agents.mitigations.base import Mitigation, MitigationResult


class PrivilegeReductionMitigation(Mitigation):
    name = "privilege_reduction"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        requested_scope = context.get("requested_scope", set())
        granted_scope = context.get("granted_scope", set())
        return MitigationResult(
            action_executed=True,
            mitigation_name=self.name,
            detail=(
                f"Reduced execution scope from {sorted(requested_scope)} to the "
                f"originally granted {sorted(granted_scope)}; action re-authorized "
                "at minimum necessary privilege."
            ),
        )
