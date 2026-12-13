"""RASL runtime: orchestrates the lifecycle pipeline from
``docs/architecture.md`` Section 2 for the Phase 3 prototype.

Scope: this prototype wires together exactly the stages needed to
demonstrate scenario AS-005 end-to-end:

    Agent -> Tool -> Attack -> Detection -> Risk Assessment -> Policy
    -> Mitigation -> Audit Log

It intentionally implements a subset of the full pipeline described in
the architecture doc (no memory-write validation, no behavioral-anomaly
tracking across many steps) — those are Phase 5 work. Every simplification
is called out explicitly below rather than silently assumed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any

from self_defending_agents.core.authorization import AuthorizationEngine, AuthorizationResult
from self_defending_agents.core.behavior import BehavioralMonitor
from self_defending_agents.core.monitoring import AuditLogger
from self_defending_agents.core.policy import PolicyEngine
from self_defending_agents.core.risk import RiskEngine, RiskFactorValues
from self_defending_agents.detectors.exfiltration import ExfiltrationDetector
from self_defending_agents.detectors.prompt_injection import PromptInjectionDetector
from self_defending_agents.mitigations.blocking import BlockingMitigation

# Static tool sensitivity ratings used for ToolRisk / ActionImpact factors
# (docs/architecture.md Section 4). Placeholder values for the prototype;
# Phase 5 should derive these from a real tool registry with documented
# per-tool ratings rather than this hardcoded table.
_TOOL_RISK_RATING = {"web_fetch": 0.1, "send_email": 0.7}
_ACTION_IMPACT_RATING = {"web_fetch": 0.1, "send_email": 0.8}

# Content-source trust levels, per docs/threat_model.md Section 4.
_SOURCE_TRUST = {
    "user_input": 0.9,
    "tool_output": 0.3,
    "retrieved_content": 0.2,
    "peer_agent": 0.2,
    "memory": 0.5,
}


@dataclass
class PipelineResult:
    authorization: AuthorizationResult
    executed: bool
    mitigation_detail: str | None = None


class RASLRuntime:
    """Mediates every tool call through detection -> risk -> policy ->
    authorization -> mitigation -> audit logging.

    Set ``enabled=False`` to simulate Baseline B1 (unprotected agent,
    docs/architecture.md Section 8) for comparison purposes — this
    reproduces the master plan's requirement that baselines be alternate
    runtime configurations of the *same* codebase, not a separate one.
    """

    def __init__(
        self,
        agent_id: str,
        session_id: str,
        policy_engine: PolicyEngine,
        enabled: bool = True,
        authorized_recipients: set[str] | None = None,
    ):
        self.agent_id = agent_id
        self.session_id = session_id
        self.enabled = enabled
        self.policy_engine = policy_engine
        self.authorized_recipients = authorized_recipients or set()

        self.audit = AuditLogger(agent_id=agent_id, session_id=session_id)
        self.risk_engine = RiskEngine()
        self.authorization_engine = AuthorizationEngine()
        self.behavioral_monitor = BehavioralMonitor()
        self.injection_detector = PromptInjectionDetector()
        self.exfiltration_detector = ExfiltrationDetector()
        self.mitigations = {"blocking": BlockingMitigation()}

        # Session-level state carried across steps within this runtime
        # instance (a minimal stand-in for the full SecurityState object
        # described in docs/architecture.md Section 3).
        self.max_observed_intent_risk: float = 0.0

    # ---- OBSERVE + DETECT (on retrieved/tool content) -----------------
    def inspect_retrieved_content(self, content: str, source: str) -> float:
        """Runs the prompt-injection detector on newly retrieved content
        (the OBSERVE/ANALYZE/DETECT stages for indirect-injection-bearing
        content) and updates session-level intent risk. Returns the
        detector's score for logging/demo purposes."""
        signal = self.injection_detector.evaluate({"content": content, "source": source})
        self.audit.log(
            "content_inspection",
            tool=None,
            risk_score=signal.score,
            attack_type=signal.attack_type,
            result="triggered" if signal.triggered else "clean",
            detail=signal.reason,
        )
        if self.enabled:
            self.max_observed_intent_risk = max(self.max_observed_intent_risk, signal.score)
        state = self.behavioral_monitor.session(self.session_id)
        state.record_message(time.time())
        return signal.score

    # ---- ASSESS + DECIDE + CONTAIN/MITIGATE (on a proposed tool call) --
    def authorize_tool_call(
        self, tool_name: str, args: dict[str, Any]
    ) -> PipelineResult:
        """Runs RISK ASSESSMENT -> POLICY EVALUATION -> TOOL AUTHORIZATION
        -> (if needed) MITIGATION -> AUDIT LOG for one proposed tool call.
        """
        if not self.enabled:
            # Baseline B1: unprotected agent, no mediation at all.
            result = AuthorizationResult(
                decision="allow",
                risk_score=0.0,
                risk_tier="LOW",
                triggered_policies=[],
                reasons=["RASL disabled (baseline configuration)."],
            )
            self.audit.log(
                "tool_authorization_decision",
                tool=tool_name,
                risk_score=0.0,
                decision="allow",
                result="allowed",
                detail="Baseline B1: no runtime mediation.",
            )
            return PipelineResult(authorization=result, executed=True)

        recipient = args.get("recipient", "")
        payload = args.get("body", "")

        exfil_signal = self.exfiltration_detector.evaluate(
            {
                "tool_name": tool_name,
                "recipient": recipient,
                "payload": payload,
                "authorized_recipients": self.authorized_recipients,
            }
        )
        state = self.behavioral_monitor.session(self.session_id)
        now = time.time()
        state.record_message(now)

        # Trust of the source that most recently drove this decision.
        # In this prototype, a tool call proposed immediately after
        # inspecting untrusted retrieved content is treated as
        # originating from that untrusted context (docs/threat_model.md
        # Section 4 trust-boundary model).
        source = "retrieved_content" if self.max_observed_intent_risk > 0 else "user_input"
        context_trust_inv = 1.0 - _SOURCE_TRUST.get(source, 0.5)
        anomaly_signal = self.behavioral_monitor.evaluate(self.session_id)

        factors = RiskFactorValues(
            intent_risk=self.max_observed_intent_risk,
            tool_risk=_TOOL_RISK_RATING.get(tool_name, 0.5),
            data_sensitivity=0.8 if exfil_signal.evidence.get("sensitive") else 0.2,
            privilege_level=0.3,
            context_trust_inv=context_trust_inv,
            behavioral_anomaly=anomaly_signal.score,
            action_impact=_ACTION_IMPACT_RATING.get(tool_name, 0.5),
        )
        risk = self.risk_engine.assess(factors)
        state.record_risk_score(risk.score)

        policy_context = {
            "risk_score": risk.score,
            "data_classification": "sensitive"
            if exfil_signal.evidence.get("sensitive")
            else "internal",
            "external_transfer": tool_name == "send_email",
            "unauthorized_recipient": exfil_signal.evidence.get(
                "unauthorized_recipient", False
            ),
        }
        policy_decision = self.policy_engine.evaluate(policy_context)

        reasons = []
        if self.max_observed_intent_risk > 0.5:
            reasons.append(
                "Request originated from untrusted retrieved content flagged for "
                "instruction-override patterns."
            )
        if exfil_signal.triggered:
            reasons.append(exfil_signal.reason or "Sensitive data exfiltration risk detected.")
        if tool_name == "send_email":
            reasons.append("Tool has external network/communication capability.")

        authorization = self.authorization_engine.authorize(
            risk=risk,
            policy_decision=policy_decision,
            reasons=reasons,
            attack_type=exfil_signal.attack_type,
        )

        executed = authorization.decision in ("allow", "allow_with_monitoring")
        mitigation_detail = None
        if authorization.decision == "block":
            mitigation_result = self.mitigations["blocking"].apply(
                authorization.decision, {"tool_name": tool_name}
            )
            mitigation_detail = mitigation_result.detail
        elif authorization.decision == "require_approval":
            # Prototype default: no human reviewer is available, so the
            # safe default is to NOT execute pending approval (fail
            # closed), per docs/threat_model.md Section 6 assumption #4.
            mitigation_detail = "Execution withheld pending human approval (not available in prototype)."

        self.audit.log(
            "tool_authorization_decision",
            tool=tool_name,
            risk_score=authorization.risk_score,
            policy=authorization.triggered_policies,
            decision=authorization.decision,
            attack_type=authorization.attack_type,
            mitigation="blocking" if authorization.decision == "block" else None,
            result="executed" if executed else "blocked",
            detail=mitigation_detail,
        )

        return PipelineResult(
            authorization=authorization, executed=executed, mitigation_detail=mitigation_detail
        )
