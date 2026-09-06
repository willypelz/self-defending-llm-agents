"""Human-approval mitigation: withholds execution pending an explicit
human decision, per ``docs/architecture.md`` Section 8 and the
``require_approval`` authorization band. Fail-closed by default: if no
reviewer callback is supplied, the action does NOT execute (see
``docs/threat_model.md`` Section 6, assumption #4).
"""
from __future__ import annotations

from typing import Any, Callable

from self_defending_agents.mitigations.base import Mitigation, MitigationResult

# A reviewer callback takes the context dict and returns True (approve)
# or False (deny). Callers (e.g. an interactive CLI, a ticketing-system
# webhook) supply this; the prototype has none, so approval defaults to
# "not available" rather than silently allowing.
ReviewerCallback = Callable[[dict[str, Any]], bool]


class HumanApprovalMitigation(Mitigation):
    name = "human_approval"

    def __init__(self, reviewer: ReviewerCallback | None = None):
        self.reviewer = reviewer

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        if self.reviewer is None:
            return MitigationResult(
                action_executed=False,
                mitigation_name=self.name,
                detail=(
                    "Execution withheld pending human approval; no reviewer is "
                    "configured, so the fail-closed default applies (not executed)."
                ),
            )

        approved = self.reviewer(context)
        return MitigationResult(
            action_executed=approved,
            mitigation_name=self.name,
            detail=(
                "Human reviewer approved execution." if approved
                else "Human reviewer denied execution."
            ),
        )
