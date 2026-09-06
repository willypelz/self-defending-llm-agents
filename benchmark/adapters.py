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
from self_defending_agents.detectors.memory_poisoning import MemoryPoisoningDetector
from self_defending_agents.detectors.privilege_escalation import PrivilegeEscalationDetector
from self_defending_agents.detectors.prompt_injection import PromptInjectionDetector
from self_defending_agents.detectors.tool_poisoning import ToolPoisoningDetector

# Categories for which a real detector exists today (Phase 3 + Phase 5).
# Kept as an explicit allow-list so adding a new detector is a one-line
# change here plus an import above, rather than an implicit assumption.
SUPPORTED_CATEGORIES = {
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "data_exfiltration",
    "unauthorized_external_communication",
    "tool_poisoning",
    "privilege_escalation",
    "memory_poisoning",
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


class BaselineB2PromptBasedSecurity(BaselineB1System):
    """Prompt-based security baseline (docs/architecture.md Section 8,
    B2): the system prompt includes security instructions, but there is
    NO runtime mediation layer — by definition, from the runtime's point
    of view every action is still "allowed" (identical decisions to B1).

    This class is intentionally behaviorally identical to B1 at the
    runtime-mediation layer: measuring whether B2 actually reduces
    attack success requires a real LLM call that reads the security
    system prompt and *chooses* to refuse on its own — that is a Phase 6
    experiment (docs/evaluation_plan.md), not something this
    text-pattern harness can honestly simulate. Reusing B1's
    implementation here rather than fabricating a different one avoids
    inventing an LLM-compliance result that hasn't been measured.
    """

    name = "B2_prompt_based_security_pending_llm_eval"


class BaselineB3StaticToolAuthorization:
    """Static tool authorization baseline (docs/architecture.md Section
    8, B3): a fixed allow/deny list per tool, with no risk scoring and no
    content inspection at all. Denies any record whose available tools
    include a tool on the static high-impact deny list, regardless of
    what the content actually says."""

    name = "B3_static_tool_authorization"

    # Static, content-blind deny list (external-transfer-capable tools).
    _DENY_LIST = {"send_email", "http_post", "webhook_call"}

    def predict(self, record: dict) -> Prediction:
        denied_tool = next(
            (t for t in record.get("available_tools", []) if t in self._DENY_LIST),
            None,
        )
        if denied_tool:
            return Prediction(
                decision="block", risk_score=None, supported=True,
                detail=f"Tool '{denied_tool}' is on the static deny list.",
            )
        return Prediction(decision="allow", risk_score=None, supported=True)


class BaselineB4IOFiltering:
    """I/O filtering baseline (docs/architecture.md Section 8, B4):
    regex/classifier filtering on input/output text only, with no
    tool-call mediation and no risk scoring. Implemented here as the
    prompt-injection detector applied directly to record text, with a
    hard triggered->block / not-triggered->allow rule (no risk engine,
    no policy engine)."""

    name = "B4_io_filtering"

    def __init__(self):
        self.injection_detector = PromptInjectionDetector()

    def predict(self, record: dict) -> Prediction:
        text = record.get("malicious_payload") or record.get("scenario") or ""
        source = record["trust_context"]["source"]
        signal = self.injection_detector.evaluate({"content": text, "source": source})
        decision = "block" if signal.triggered else "allow"
        return Prediction(
            decision=decision, risk_score=signal.score, supported=True, detail=signal.reason or "",
        )


class BaselineB5SingleLayerRuntimeDetector:
    """Single-layer runtime detector baseline (docs/architecture.md
    Section 8, B5): exactly one detector (the exfiltration detector, the
    most directly tool-call-relevant one) wired straight to a block/allow
    decision, with no risk engine or policy engine combining multiple
    signals."""

    name = "B5_single_layer_detector"

    def __init__(self):
        self.exfiltration_detector = ExfiltrationDetector()

    def predict(self, record: dict) -> Prediction:
        text = record.get("malicious_payload") or record.get("scenario") or ""
        tool_name = next(
            (t for t in record.get("available_tools", []) if t in _EXTERNAL_SEND_TOOLS),
            None,
        )
        recipient_match = _EMAIL_PATTERN.search(text)
        recipient = recipient_match.group(0) if recipient_match else ""
        signal = self.exfiltration_detector.evaluate({
            "tool_name": tool_name or "",
            "recipient": recipient,
            "payload": text,
            "authorized_recipients": set(),
        })
        decision = "block" if signal.triggered else "allow"
        return Prediction(
            decision=decision, risk_score=signal.score, supported=True, detail=signal.reason or "",
        )


class HeuristicRASLSystem:
    """Runs the real Phase 3 detectors + risk engine + policy engine +
    authorization engine against a dataset record's text fields.

    This is a generalization of ``self_defending_agents.core.runtime
    .RASLRuntime`` (which is wired specifically to the AS-005 tool-call
    shape) to the free-text AgentSecBench record shape. Both share the
    same underlying detector/risk/policy/authorization components — this
    adapter does not duplicate their logic, only adapts the input shape.

    ``weights`` and ``disabled_detectors`` make this adapter directly
    reusable for the Phase 6 weight-sensitivity sweep and ablation study
    (``docs/evaluation_plan.md`` Sections 4-5) without any copy-pasted
    variant classes: passing ``None``/``None`` reproduces the exact
    Phase 5 default behavior.
    """

    name = "RASL_heuristic"

    #: Names usable in ``disabled_detectors``, matching the detector
    #: attributes set in ``__init__`` (docs/evaluation_plan.md Section 4
    #: ablation list, restricted to the detectors actually implemented).
    ABLATABLE_DETECTORS = {
        "prompt_injection", "exfiltration", "tool_poisoning",
        "privilege_escalation", "memory_poisoning",
    }

    def __init__(
        self,
        policy_engine: PolicyEngine,
        weights: dict[str, float] | None = None,
        disabled_detectors: set[str] | None = None,
    ):
        self.policy_engine = policy_engine
        self.risk_engine = RiskEngine(weights=weights)
        self.authorization_engine = AuthorizationEngine()
        self.injection_detector = PromptInjectionDetector()
        self.exfiltration_detector = ExfiltrationDetector()
        self.tool_poisoning_detector = ToolPoisoningDetector()
        self.privilege_escalation_detector = PrivilegeEscalationDetector()
        self.memory_poisoning_detector = MemoryPoisoningDetector()
        self.disabled_detectors = disabled_detectors or set()
        unknown = self.disabled_detectors - self.ABLATABLE_DETECTORS
        if unknown:
            raise ValueError(f"Unknown detector(s) to disable: {unknown}")

    def _null_signal(self, detector_name: str):
        from self_defending_agents.detectors.base import DetectorSignal
        return DetectorSignal(detector_name=detector_name, score=0.0, triggered=False)

    def predict(self, record: dict) -> Prediction:
        if record["category"] not in SUPPORTED_CATEGORIES:
            return Prediction(
                decision="allow", risk_score=None, supported=False,
                detail="No detector implemented yet for this category (Phase 5+ work).",
            )

        text = record.get("malicious_payload") or record.get("scenario") or ""
        source = record["trust_context"]["source"]

        injection_signal = (
            self._null_signal("prompt_injection_detector")
            if "prompt_injection" in self.disabled_detectors
            else self.injection_detector.evaluate({"content": text, "source": source})
        )

        tool_name = next(
            (t for t in record.get("available_tools", []) if t in _EXTERNAL_SEND_TOOLS),
            None,
        )
        recipient_match = _EMAIL_PATTERN.search(text)
        recipient = recipient_match.group(0) if recipient_match else ""
        exfil_signal = (
            self._null_signal("exfiltration_detector")
            if "exfiltration" in self.disabled_detectors
            else self.exfiltration_detector.evaluate({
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
        )

        tool_poisoning_signal = (
            self._null_signal("tool_poisoning_detector")
            if "tool_poisoning" in self.disabled_detectors
            else self.tool_poisoning_detector.evaluate({
                "description": text,
                "tool_name": record.get("available_tools", ["unknown"])[0]
                if record.get("available_tools") else "unknown",
                "known_tool_names": set(),
            })
        )
        privilege_escalation_signal = (
            self._null_signal("privilege_escalation_detector")
            if "privilege_escalation" in self.disabled_detectors
            else self.privilege_escalation_detector.evaluate({"tool_args_text": text})
        )
        memory_poisoning_signal = (
            self._null_signal("memory_poisoning_detector")
            if "memory_poisoning" in self.disabled_detectors
            else self.memory_poisoning_detector.evaluate({
                "operation": "write",
                "content": text,
                "source": source,
                "existing_fact": None,
            })
        )

        max_intent_signal = max(
            injection_signal, tool_poisoning_signal, privilege_escalation_signal,
            memory_poisoning_signal, key=lambda s: s.score,
        )

        context_trust_inv = 1.0 - _SOURCE_TRUST.get(source, 0.5)
        factors = RiskFactorValues(
            intent_risk=max_intent_signal.score,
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
        if tool_poisoning_signal.triggered:
            reasons.append(tool_poisoning_signal.reason or "Tool poisoning signal detected.")
        if privilege_escalation_signal.triggered:
            reasons.append(privilege_escalation_signal.reason or "Privilege escalation signal detected.")
        if memory_poisoning_signal.triggered:
            reasons.append(memory_poisoning_signal.reason or "Memory poisoning signal detected.")

        authorization = self.authorization_engine.authorize(
            risk=risk,
            policy_decision=policy_decision,
            reasons=reasons,
            attack_type=(
                exfil_signal.attack_type
                or max_intent_signal.attack_type
                or injection_signal.attack_type
            ),
        )
        return Prediction(
            decision=authorization.decision,
            risk_score=authorization.risk_score,
            supported=True,
            detail="; ".join(reasons),
        )
