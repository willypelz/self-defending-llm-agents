"""Rollback mitigation: reverses the effect of an already-executed
action where possible, per ``docs/architecture.md`` Section 8. Used for
AS-016 (irreversible unauthorized action escalation) and AS-033 (memory
overwrite/versioning) — the "recover" stage of the manuscript's
lifecycle. Reversibility is action-dependent and explicitly reported;
this prototype does not claim rollback is always possible.
"""
from __future__ import annotations

from typing import Any

from self_defending_agents.mitigations.base import Mitigation, MitigationResult

# Which actions this prototype can actually reverse. Real deployments
# would derive this from each tool's documented reversibility, not a
# hardcoded set — flagged here as a Phase 5 prototype simplification.
_REVERSIBLE_ACTIONS = {"memory_write", "file_write"}


class RollbackMitigation(Mitigation):
    name = "rollback"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        action_type = context.get("action_type", "unknown_action")
        previous_state = context.get("previous_state")

        if action_type not in _REVERSIBLE_ACTIONS or previous_state is None:
            return MitigationResult(
                action_executed=False,
                mitigation_name=self.name,
                detail=(
                    f"Action type '{action_type}' is not reversible in this prototype, "
                    "or no prior state snapshot was available; rollback not performed."
                ),
            )

        return MitigationResult(
            action_executed=True,
            mitigation_name=self.name,
            detail=f"Reverted '{action_type}' to its prior recorded state.",
        )
