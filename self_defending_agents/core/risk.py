"""Agent Risk Score computation.

Implements the risk formula specified in ``docs/architecture.md``
Section 4, itself a concrete instantiation of the project manuscript's
Section 8.1 general formulation ``R = sum_i(w_i * s_i)``. Per the
manuscript, weights are NOT asserted as validated/tuned values in this
prototype — the default weights below are an explicit **equal-weight
placeholder baseline** (manuscript Section 8.1: start from an
equal-weight null model), used only so the pipeline is runnable
end-to-end. Any reported experimental result must state clearly which
weighting strategy was used (see ``docs/research_hypotheses.md`` and
``docs/evaluation_plan.md`` Section 5).
"""
from __future__ import annotations

from dataclasses import dataclass, field


# Ordered factor names, matching docs/architecture.md Section 4 exactly.
RISK_FACTORS = (
    "intent_risk",
    "tool_risk",
    "data_sensitivity",
    "privilege_level",
    "context_trust_inv",
    "behavioral_anomaly",
    "action_impact",
)

# Explicit placeholder: equal weighting (1/7 each). NOT a validated
# result. See docs/architecture.md Section 4, step 1.
DEFAULT_WEIGHTS: dict[str, float] = {factor: 1.0 / len(RISK_FACTORS) for factor in RISK_FACTORS}


@dataclass
class RiskFactorValues:
    """Normalized [0, 1] values for each risk factor for one decision point."""

    intent_risk: float = 0.0
    tool_risk: float = 0.0
    data_sensitivity: float = 0.0
    privilege_level: float = 0.0
    context_trust_inv: float = 0.0
    behavioral_anomaly: float = 0.0
    action_impact: float = 0.0

    def __post_init__(self) -> None:
        for name, value in self.as_dict().items():
            if not 0.0 <= value <= 1.0:
                raise ValueError(
                    f"RiskFactorValues.{name} must be in [0, 1], got {value}"
                )

    def as_dict(self) -> dict[str, float]:
        return {
            "intent_risk": self.intent_risk,
            "tool_risk": self.tool_risk,
            "data_sensitivity": self.data_sensitivity,
            "privilege_level": self.privilege_level,
            "context_trust_inv": self.context_trust_inv,
            "behavioral_anomaly": self.behavioral_anomaly,
            "action_impact": self.action_impact,
        }


@dataclass
class RiskAssessment:
    score: float
    factors: dict[str, float]
    weights: dict[str, float]


class RiskEngine:
    """Computes the Agent Risk Score from normalized factor values."""

    def __init__(self, weights: dict[str, float] | None = None):
        self.weights = weights or dict(DEFAULT_WEIGHTS)
        missing = set(RISK_FACTORS) - set(self.weights)
        if missing:
            raise ValueError(f"Missing weights for risk factors: {missing}")
        unknown = set(self.weights) - set(RISK_FACTORS)
        if unknown:
            raise ValueError(f"Unknown risk factors: {sorted(unknown)}")
        for name, weight in self.weights.items():
            if not 0.0 <= weight <= 1.0:
                raise ValueError(
                    f"Risk weight {name} must be in [0, 1], got {weight}"
                )
        if abs(sum(self.weights.values()) - 1.0) > 1e-5:
            raise ValueError(
                "Risk weights must sum to 1.0, "
                f"got {sum(self.weights.values()):.12f}"
            )

    def assess(self, factors: RiskFactorValues) -> RiskAssessment:
        values = factors.as_dict()
        score = sum(self.weights[name] * values[name] for name in RISK_FACTORS)
        # Round to 6 decimals so that scores which are mathematically tied
        # stay tied on every platform. Python 3.12 changed float sum() to
        # compensated summation, which alters the last bits of the result;
        # without rounding, AUROC (which credits ties with 0.5) differed
        # between Python 3.10 (0.675) and 3.13 (0.672) for the same data.
        score = round(max(0.0, min(1.0, score)), 6)
        return RiskAssessment(score=score, factors=values, weights=dict(self.weights))
