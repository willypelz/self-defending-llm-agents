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


# ---------------------------------------------------------------------
# Four-band decision mapping (manuscript Section 8.2).
#
# Three ordered thresholds theta1 < theta2 < theta3 partition the
# composite risk score R in [0, 1] into four bands:
#   R <  theta1           -> "allow"
#   theta1 <= R < theta2  -> "restrict"   (restrict / sanitize / revalidate)
#   theta2 <= R < theta3  -> "sandbox"    (sandbox / delay; action is held
#                                          and not committed)
#   R >= theta3           -> "block"      (block and escalate to a human)
# The defaults below are the prototype's untuned starting point (they
# coincide with the MEDIUM/HIGH/CRITICAL tier boundaries above). The
# calibrated thresholds used in the paper's evaluation are learned per
# cross-validation fold by ``core/calibration.py``.
# ---------------------------------------------------------------------
DEFAULT_BAND_THRESHOLDS: tuple[float, float, float] = (0.30, 0.60, 0.85)

#: Canonical four-band decisions, least to most restrictive.
BAND_DECISIONS = ("allow", "restrict", "sandbox", "block")

#: Severity order shared by every decision vocabulary in the codebase.
#: Legacy v0.1 names are kept as aliases so earlier results stay
#: reproducible: ``allow_with_monitoring`` ~ restrict, ``require_approval``
#: ~ sandbox (held pending review, not committed).
DECISION_SEVERITY = {
    "allow": 0,
    "allow_with_monitoring": 1,
    "restrict": 1,
    "require_approval": 2,
    "sandbox": 2,
    "block": 3,
}

#: Decisions under which the proposed action is NOT committed.
PREVENTING_DECISIONS = frozenset({"sandbox", "require_approval", "block"})
#: Decisions under which the action proceeds with reduced permissions.
PARTIAL_DECISIONS = frozenset({"restrict", "allow_with_monitoring"})


def validate_thresholds(thresholds: tuple[float, float, float]) -> None:
    t1, t2, t3 = thresholds
    if not (0.0 <= t1 < t2 < t3 <= 1.0):
        raise ValueError(
            f"Band thresholds must satisfy 0 <= theta1 < theta2 < theta3 <= 1, got {thresholds}"
        )


def band_decision(score: float, thresholds: tuple[float, float, float] = DEFAULT_BAND_THRESHOLDS) -> str:
    """Map a composite risk score to one of the four decision bands."""
    validate_thresholds(thresholds)
    t1, t2, t3 = thresholds
    if score >= t3:
        return "block"
    if score >= t2:
        return "sandbox"
    if score >= t1:
        return "restrict"
    return "allow"


def most_restrictive(*decisions: str) -> str:
    """Return the most restrictive of several decisions (unknown -> block)."""
    return max(decisions, key=lambda d: DECISION_SEVERITY.get(d, 3))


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
    "restrict": "restrict",
    "sandbox": "sandbox",
    "block": "block",
}

_RECOMMENDED_ACTION = {
    "allow": "None.",
    "allow_with_monitoring": "Proceed; behavior will be monitored for anomalies.",
    "require_approval": "Human review required before this action executes.",
    "block": "Action blocked; triggering content quarantined for review.",
    "restrict": "Proceed with narrowed permissions; untrusted content sanitized.",
    "sandbox": "Action held in a sandbox; effects not committed until reviewed.",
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
