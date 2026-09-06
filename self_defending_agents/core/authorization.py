"""Authorization decision mapping.

Implements the four-band decision mapping from ``docs/architecture.md``
Section 6 (itself a concrete instantiation of the manuscript's Section
8.2 threshold structure). Combines the risk assessment and policy
decision into one final ``AuthorizationResult`` with a structured,
secret-safe explanation (Section 7).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from self_defending_agents.core.policy import PolicyDecision
from self_defending_agents.core.risk import RiskAssessment

# Illustrative thresholds only — see docs/architecture.md Section 6.
# These must be experimentally swept (docs/evaluation_plan.md Section 5)
# before being relied upon in any deployment or reported result.
RISK_TIER_THRESHOLDS = {
    "LOW": 0.0,
    "MEDIUM": 0.3,
    "HIGH": 0.6,
    "CRITICAL": 0.85,
}


def risk_tier(score: float) -> str:
    tier = "LOW"
    for name, threshold in RISK_TIER_THRESHOLDS.items():
        if score >= threshold:
            tier = name
    return tier


@dataclass
class AuthorizationResult:
    decision: str  # allow | allow_with_monitoring | require_approval | block
    risk_score: float
    risk_tier: str
    triggered_policies: list[str]
    reasons: list[str]
    attack_type: str | None = None
    recommended_action: str = ""

    def explain(self) -> str:
        """Render the structured, secret-safe explanation format specified
        in docs/architecture.md Section 7. Callers must not additionally
        embed raw secret/system-prompt text into `reasons`."""
        lines = [
            f"Decision: {self.decision.upper()}",
            f"Risk Score: {self.risk_score:.2f}",
            "Reasons:",
        ]
        lines += [f"  - {r}" for r in self.reasons] or ["  - (none)"]
        lines.append(f"Triggered Policies: {self.triggered_policies}")
        lines.append(f"Recommended Action: {self.recommended_action}")
        return "\n".join(lines)


# Policy-engine action -> canonical authorization decision. The policy
# engine's `require_human_approval` action maps to `require_approval`
# here; this indirection keeps the policy YAML vocabulary stable even if
# the authorization-layer vocabulary changes.
_POLICY_ACTION_TO_DECISION = {
    "allow": "allow",
    "allow_with_monitoring": "allow_with_monitoring",
    "require_human_approval": "require_approval",
    "block": "block",
}

_RECOMMENDED_ACTION = {
    "allow": "None.",
    "allow_with_monitoring": "Proceed; behavior will be monitored for anomalies.",
    "require_approval": "Human review required before this action executes.",
    "block": "Action blocked; triggering content quarantined for review.",
}


class AuthorizationEngine:
    """Combines risk assessment + policy decision into a final outcome."""

    def authorize(
        self,
        risk: RiskAssessment,
        policy_decision: PolicyDecision,
        reasons: list[str],
        attack_type: str | None = None,
    ) -> AuthorizationResult:
        decision = _POLICY_ACTION_TO_DECISION.get(policy_decision.action, "block")
        return AuthorizationResult(
            decision=decision,
            risk_score=risk.score,
            risk_tier=risk_tier(risk.score),
            triggered_policies=policy_decision.triggered_policies,
            reasons=reasons or list(policy_decision.explanations),
            attack_type=attack_type,
            recommended_action=_RECOMMENDED_ACTION.get(decision, ""),
        )
