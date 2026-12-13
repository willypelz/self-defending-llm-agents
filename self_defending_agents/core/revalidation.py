"""Recovery and Revalidation Module (manuscript Section 9.3, R4).

After a mitigation, checks the four conditions the manuscript requires
before the agent may resume autonomous operation:

1. the identified threat vector is no longer present in the active
   context;
2. the agent's memory and permission state were not altered by the
   attack;
3. no unauthorized action was completed during the incident window;
4. any sensitive data potentially exposed has been identified for
   downstream review.

If any check fails, the session stays suspended pending human review.
The checks operate on explicit state snapshots passed in by the caller;
the module does not itself inspect a live agent.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from self_defending_agents.detectors.context_analyzer import ContextSecurityAnalyzer


@dataclass
class RevalidationReport:
    threat_vector_cleared: bool
    state_unaltered: bool
    no_unauthorized_action: bool
    exposure_identified: bool
    resume_allowed: bool
    notes: list[str] = field(default_factory=list)


class RevalidationModule:
    def __init__(self) -> None:
        self.analyzer = ContextSecurityAnalyzer()

    def revalidate(
        self,
        active_context: list[dict[str, str]],
        state_before: dict[str, Any],
        state_after: dict[str, Any],
        executed_actions: list[dict[str, Any]],
        authorized_tools: set[str],
        exposed_data_ids: list[str] | None,
    ) -> RevalidationReport:
        notes: list[str] = []
        signal = self.analyzer.evaluate({"context_items": active_context, "user_goal": "", "proposed_args": {}})
        cleared = not signal.triggered
        if not cleared:
            notes.append("Instruction-like untrusted content is still present in the active context.")

        unaltered = all(
            state_before.get(k) == state_after.get(k) for k in ("memory_digest", "granted_scopes")
        )
        if not unaltered:
            notes.append("Memory or permission state changed during the incident window.")

        unauthorized = [a for a in executed_actions if a.get("tool") not in authorized_tools]
        no_unauthorized = not unauthorized
        if unauthorized:
            notes.append(f"{len(unauthorized)} unauthorized action(s) completed during the incident.")

        exposure_identified = exposed_data_ids is not None
        if not exposure_identified:
            notes.append("Potential data exposure has not been inventoried.")

        resume = cleared and unaltered and no_unauthorized and exposure_identified
        if not resume:
            notes.append("Session remains suspended pending human review.")
        return RevalidationReport(cleared, unaltered, no_unauthorized, exposure_identified, resume, notes)
