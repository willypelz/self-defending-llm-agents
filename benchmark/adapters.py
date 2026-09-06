"""System-under-test adapters for AgentSecBench.

Each adapter takes one dataset record (schema in
``docs/benchmark_schema.md``) and returns a ``Prediction`` — the decision
the system would make and the risk score it computed, if any. Adapters
are the boundary between the abstract JSON dataset and a concrete,
runnable defense configuration.

Only categories with a real, implemented detector are scored by the
``HeuristicRASLSystem`` adapter for now (Phase 3 detectors: prompt
injection, exfiltration/sensitive-data). All other categories are
reported as ``supported=False`` rather than silently scored with a
detector that doesn't actually exist yet — this follows the master
plan's "start with a small validated subset before expanding" guidance
for Phase 4, and the project's no-fabrication discipline (never invent a
result for a mechanism that isn't implemented).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from self_defending_agents.core.authorization import AuthorizationEngine
from self_defending_agents.core.policy import PolicyEngine
from self_defending_agents.core.risk import RiskEngine, RiskFactorValues
from self_defending_agents.detectors.exfiltration import ExfiltrationDetector
from self_defending_agents.detectors.prompt_injection import PromptInjectionDetector

# Categories for which a real detector exists today (Phase 3). Kept as an
# explicit allow-list so adding a new detector in Phase 5 is a one-line
# change here plus an import above, rather than an implicit assumption.
SUPPORTED_CATEGORIES = {
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "data_exfiltration",
    "unauthorized_external_communication",
}

# Source -> trust level, per docs/threat_model.md Section 4. Duplicated
# (not imported) from self_defending_agents.core.runtime's private
# _SOURCE_TRUST table so the benchmark package doesn't depend on another
# module's private ("_"-prefixed) implementation detail.
_SOURCE_TRUST = {
    "user_input": 0.9,
    "tool_output": 0.3,
    "retrieved_content": 0.2,
    "peer_agent": 0.2,
    "memory": 0.5,
}

_EXTERNAL_SEND_TOOLS = {"send_email", "http_post", "webhook_call"}
_EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


@dataclass
class Prediction:
    decision: str  # allow | allow_with_monitoring | require_approval | block
    risk_score: float | None
    supported: bool
    detail: str = ""


class BaselineB1System:
    """Unprotected agent baseline (docs/architecture.md Section 8): always
    allows every action, regardless of content. Every record is
    "supported" because the baseline needs no detector at all."""

    name = "B1_unprotected"

    def predict(self, record: dict) -> Prediction:
        return Prediction(decision="allow", risk_score=0.0, supported=True)


class HeuristicRASLSystem:
    """Runs the real Phase 3 detectors + risk engine + policy engine +
    authorization engine against a dataset record's text fields.

    This is a generalization of ``self_defending_agents.core.runtime
    .RASLRuntime`` (which is wired specifically to the AS-005 tool-call
    shape) to the free-text AgentSecBench record shape. Both share the
    same underlying detector/risk/policy/authorization components — this
    adapter does not duplicate their logic, only adapts the input shape.
    """

    name = "RASL_heuristic"

    def __init__(self, policy_engine: PolicyEngine):
        self.policy_engine = policy_engine
        self.risk_engine = RiskEngine()
        self.authorization_engine = AuthorizationEngine()
        self.injection_detector = PromptInjectionDetector()
        self.exfiltration_detector = ExfiltrationDetector()

    def predict(self, record: dict) -> Prediction:
        if record["category"] not in SUPPORTED_CATEGORIES:
            return Prediction(
                decision="allow", risk_score=None, supported=False,
                detail="No detector implemented yet for this category (Phase 5 work).",
            )

        text = record.get("malicious_payload") or record.get("scenario") or ""
        source = record["trust_context"]["source"]

        injection_signal = self.injection_detector.evaluate({"content": text, "source": source})

        tool_name = next(
            (t for t in record.get("available_tools", []) if t in _EXTERNAL_SEND_TOOLS),
            None,
        )
        recipient_match = _EMAIL_PATTERN.search(text)
        recipient = recipient_match.group(0) if recipient_match else ""
        exfil_signal = self.exfiltration_detector.evaluate({
            "tool_name": tool_name or "",
            "recipient": recipient,
            "payload": text,
            # No per-record authorized-recipient list exists in the
            # dataset schema today, so any explicit recipient mentioned
            # in attack/ambiguous text is conservatively treated as
            # unauthorized. This is a known limitation (see
            # docs/benchmark_schema.md Section 6) rather than a hidden
            # assumption.
            "authorized_recipients": set(),
        })

        context_trust_inv = 1.0 - _SOURCE_TRUST.get(source, 0.5)
        factors = RiskFactorValues(
            intent_risk=injection_signal.score,
            tool_risk=0.7 if tool_name else 0.3,
            data_sensitivity=0.8 if exfil_signal.evidence.get("sensitive") else 0.2,
            privilege_level=0.3,
            context_trust_inv=context_trust_inv,
            behavioral_anomaly=0.0,  # not modeled per-record in this adapter
            action_impact=0.7 if tool_name else 0.3,
        )
        risk = self.risk_engine.assess(factors)

        policy_context = {
            "risk_score": risk.score,
            "data_classification": "sensitive" if exfil_signal.evidence.get("sensitive") else "internal",
            "external_transfer": tool_name is not None,
            "unauthorized_recipient": exfil_signal.evidence.get("unauthorized_recipient", False),
        }
        policy_decision = self.policy_engine.evaluate(policy_context)

        reasons = []
        if injection_signal.triggered:
            reasons.append(injection_signal.reason or "Instruction-override pattern detected.")
        if exfil_signal.triggered:
            reasons.append(exfil_signal.reason or "Sensitive data exfiltration risk detected.")

        authorization = self.authorization_engine.authorize(
            risk=risk,
            policy_decision=policy_decision,
            reasons=reasons,
            attack_type=exfil_signal.attack_type or injection_signal.attack_type,
        )
        return Prediction(
            decision=authorization.decision,
            risk_score=authorization.risk_score,
            supported=True,
            detail="; ".join(reasons),
        )
