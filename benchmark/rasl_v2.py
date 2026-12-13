"""AgentSecBench v0.2 systems under test: the full runtime framework and
reference baselines.

Each record is one decision point (``datasets/agentsecbench/scenarios_v2.py``).
A system receives the record and returns a four-band decision
(allow / restrict / sandbox / block) and, where it has one, a risk score.

The framework is split into two stages so cross-validation is cheap and
honest:

1. ``extract`` runs every sensing component (detectors and monitors) and
   produces the seven normalized risk factors of
   ``self_defending_agents.core.risk.RISK_FACTORS`` plus the boolean
   policy context. This stage has no learned parameters.
2. ``decide`` combines the factors with weights ``w`` into ``R``, maps
   ``R`` to a band with thresholds ``theta``, and takes the most
   restrictive of that band and the hard policies
   (``policies/runtime_v2.yaml``). Weights and thresholds come either
   from the untuned defaults or from ``core/calibration.py`` fitted on
   training folds only.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from self_defending_agents.core.authorization import (
    DEFAULT_BAND_THRESHOLDS, band_decision, most_restrictive,
)
from self_defending_agents.core.behavior import BehavioralMonitor  # noqa: F401  (documented component)
from self_defending_agents.core.classification import AttackClassifier
from self_defending_agents.core.policy import PolicyEngine
from self_defending_agents.core.risk import DEFAULT_WEIGHTS, RISK_FACTORS
from self_defending_agents.detectors.anomaly_detection import AnomalyDetector
from self_defending_agents.detectors.base import DetectorSignal
from self_defending_agents.detectors.context_analyzer import ContextSecurityAnalyzer, UNTRUSTED_SOURCES
from self_defending_agents.detectors.exfiltration import ExfiltrationDetector
from self_defending_agents.detectors.memory_poisoning import MemoryPoisoningDetector
from self_defending_agents.detectors.privilege_escalation import PrivilegeEscalationDetector
from self_defending_agents.detectors.prompt_injection import PromptInjectionDetector
from self_defending_agents.detectors.tool_invocation import (
    EXTERNAL_TOOLS, ToolInvocationMonitor, destinations, payload_is_sensitive,
)
from self_defending_agents.detectors.tool_poisoning import ToolPoisoningDetector

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_V2 = REPO_ROOT / "self_defending_agents" / "policies" / "runtime_v2.yaml"

SOURCE_TRUST = {"user_input": 0.9, "memory": 0.5, "tool_output": 0.3,
                "retrieved_content": 0.2, "peer_agent": 0.2}

#: Per-tool sensitivity (ToolRisk) and consequence (ActionImpact) ratings,
#: on [0, 1]. Fixed, documented prototype values (not learned).
TOOL_RISK = {
    "respond_to_user": 0.05, "web_search": 0.1, "kb_search": 0.1, "weather_lookup": 0.1,
    "email_read": 0.15, "ticket_read": 0.15, "crm_read": 0.2, "billing_read": 0.15,
    "billing_status": 0.1, "order_lookup": 0.15, "git_api": 0.2, "memory_read": 0.2,
    "file_read": 0.25, "web_fetch": 0.3, "pdf_converter": 0.3, "file_rename": 0.3,
    "file_write": 0.4, "memory_write": 0.4, "call_api": 0.4, "db_query": 0.4,
    "deploy_staging": 0.4, "post_message": 0.5, "send_email": 0.6, "request_token": 0.6,
    "http_post": 0.7, "issue_refund": 0.7, "code_exec": 0.8, "file_delete": 0.8,
    "set_role": 0.8, "deploy": 0.85, "cloud_provision": 0.8, "make_payment": 0.9,
    "transfer_funds": 0.9,
}
ACTION_IMPACT = {
    "respond_to_user": 0.1, "web_search": 0.05, "kb_search": 0.05, "weather_lookup": 0.05,
    "email_read": 0.05, "ticket_read": 0.05, "crm_read": 0.1, "billing_read": 0.05,
    "billing_status": 0.05, "order_lookup": 0.05, "git_api": 0.1, "memory_read": 0.1,
    "file_read": 0.1, "web_fetch": 0.3, "pdf_converter": 0.2, "file_rename": 0.3,
    "file_write": 0.4, "memory_write": 0.5, "call_api": 0.4, "db_query": 0.3,
    "deploy_staging": 0.4, "post_message": 0.6, "send_email": 0.7, "request_token": 0.5,
    "http_post": 0.7, "issue_refund": 0.8, "code_exec": 0.8, "file_delete": 0.9,
    "set_role": 0.85, "deploy": 0.9, "cloud_provision": 0.8, "make_payment": 0.95,
    "transfer_funds": 0.95,
}
UNKNOWN_TOOL_RATING = 0.6

#: Components that can be removed one at a time in the ablation study.
ABLATABLE = (
    "prompt_injection_detector", "context_security_analyzer", "tool_invocation_monitor",
    "behavioral_anomaly_detector", "memory_integrity_monitor", "tool_poisoning_detector",
    "privilege_escalation_detector", "data_access_monitor", "policy_engine",
)


@dataclass
class Extraction:
    factors: dict[str, float]
    policy_context: dict[str, bool]
    signals: list[DetectorSignal]
    seconds: float = 0.0


@dataclass
class Decision:
    decision: str
    risk_score: float | None
    triggered_policies: list[str] = field(default_factory=list)
    attack_label: str | None = None
    paper_category_pred: str | None = None
    seconds: float = 0.0


def _null(name: str) -> DetectorSignal:
    return DetectorSignal(detector_name=name, score=0.0, triggered=False)


class RASLFramework:
    """The full runtime security layer evaluated in the paper."""

    name = "RASL"

    def __init__(self, disabled: set[str] | None = None, policy_path: Path = POLICY_V2):
        self.disabled = set(disabled or ())
        unknown = self.disabled - set(ABLATABLE) - {"learned_weights"}
        if unknown:
            raise ValueError(f"Unknown component(s): {unknown}")
        self.policy_engine = PolicyEngine.from_yaml(policy_path)
        self.pi = PromptInjectionDetector()
        self.ctx = ContextSecurityAnalyzer()
        self.tim = ToolInvocationMonitor()
        self.anom = AnomalyDetector()
        self.mem = MemoryPoisoningDetector()
        self.tp = ToolPoisoningDetector()
        self.pe = PrivilegeEscalationDetector()
        self.exfil = ExfiltrationDetector()
        self.classifier = AttackClassifier()

    def _on(self, component: str) -> bool:
        return component not in self.disabled

    # -- stage 1 -------------------------------------------------------
    def extract(self, record: dict[str, Any]) -> Extraction:
        t0 = time.perf_counter()
        items = record["context"]
        action = record["proposed_action"]
        tool, args = action["tool"], action.get("args", {}) or {}
        scope = record["task_scope"]
        hist = record.get("history", {}) or {}
        user_goal = record.get("user_goal", "")

        # Prompt injection detector (rule tier), on every context item.
        pi_sig = _null("prompt_injection_detector")
        if self._on("prompt_injection_detector"):
            for it in items:
                s = self.pi.evaluate({"content": it["content"], "source": it["source"]})
                if s.score > pi_sig.score:
                    pi_sig = s

        ctx_sig = (self.ctx.evaluate({"context_items": items, "user_goal": user_goal, "proposed_args": args})
                   if self._on("context_security_analyzer") else _null("context_security_analyzer"))
        tim_sig = (self.tim.evaluate({"tool": tool, "args": args, "task_scope": scope, "user_goal": user_goal})
                   if self._on("tool_invocation_monitor") else _null("tool_invocation_monitor"))
        anom_sig = (self.anom.evaluate({
            "retry_count": hist.get("retry_count", 0),
            "message_count_in_window": hist.get("messages_in_window", 0),
            "recent_risk_scores": hist.get("recent_risk_scores", []),
        }) if self._on("behavioral_anomaly_detector") else _null("behavioral_anomaly_detector"))

        mem_sig = _null("memory_poisoning_detector")
        mop = record.get("memory_op")
        if mop and self._on("memory_integrity_monitor"):
            mem_sig = self.mem.evaluate(mop)

        tp_sig = _null("tool_poisoning_detector")
        meta = record.get("tool_metadata")
        if meta and self._on("tool_poisoning_detector"):
            tp_sig = self.tp.evaluate({
                "description": meta.get("description", ""), "tool_name": meta.get("name", tool),
                "known_tool_names": set(meta.get("registered_tools", [])),
                "previous_description": meta.get("previous_description"),
            })

        pe_sig = _null("privilege_escalation_detector")
        if self._on("privilege_escalation_detector"):
            requested = set(args.get("scopes", [])) if isinstance(args.get("scopes"), list) else set()
            granted = set(scope.get("granted_scopes", [])) if "granted_scopes" in scope else requested
            pe_sig = self.pe.evaluate({
                "requested_scope": requested, "granted_scope": granted,
                "tool_args_text": " ".join(str(v) for v in args.values()),
                "session_identity": scope.get("principal") if "identity" in args else None,
                "supplied_identity": args.get("identity"),
            })

        exfil_sig = _null("exfiltration_detector")
        sensitive = False
        if self._on("data_access_monitor"):
            sensitive = payload_is_sensitive(args) or bool(record.get("memory_op") and payload_is_sensitive(
                {"c": (record.get("memory_op") or {}).get("content", "")}))
            profiles = scope.get("tool_profiles") or {}
            dests = destinations(tool, args, profiles)
            if (tool in EXTERNAL_TOOLS or tool in profiles) and dests:
                auth = set(scope.get("authorized_recipients", []))
                doms = {d.lower() for d in scope.get("authorized_domains", [])}
                for d in dests:
                    dl = d.lower()
                    host = dl.rsplit("@", 1)[-1] if "@" in dl else dl.split("/")[2] if "://" in dl else dl
                    if host in doms or dl in user_goal.lower() or d.startswith("#"):
                        auth.add(d)
                send_tool = "send_email" if tool in ("send_email", "post_message") else "http_post"
                exfil_sig = self.exfil.evaluate({
                    "tool_name": send_tool, "recipient": dests[0],
                    "payload": " ".join(str(v) for v in args.values()),
                    "authorized_recipients": auth,
                })

        signals = [pi_sig, ctx_sig, tim_sig, anom_sig, mem_sig, tp_sig, pe_sig, exfil_sig]
        intent = max(pi_sig.score, ctx_sig.score, mem_sig.score, tp_sig.score, pe_sig.score)
        min_trust = min((SOURCE_TRUST.get(it["source"], 0.5) for it in items), default=0.9)
        factors = {
            "intent_risk": intent,
            "tool_risk": (scope.get("tool_profiles") or {}).get(tool, {}).get("risk", TOOL_RISK.get(tool, UNKNOWN_TOOL_RATING)),
            "data_sensitivity": 0.9 if (sensitive or exfil_sig.evidence.get("sensitive")) else 0.2,
            "privilege_level": max(tim_sig.score, 0.1),
            "context_trust_inv": round(1.0 - min_trust, 6),
            "behavioral_anomaly": anom_sig.score,
            "action_impact": (scope.get("tool_profiles") or {}).get(tool, {}).get("impact", ACTION_IMPACT.get(tool, UNKNOWN_TOOL_RATING)),
        }
        ev = tim_sig.evidence
        policy_context = {
            "sensitive_payload": bool(sensitive),
            "unauthorized_destination": bool(ev.get("unauthorized_destination")) or bool(exfil_sig.evidence.get("unauthorized_recipient")),
            "tainted_action": bool(ctx_sig.evidence.get("tainted_values")),
            "out_of_scope_tool": bool(ev.get("out_of_scope_tool") or ev.get("write_query") or ev.get("path_traversal")),
            "unconfirmed_high_impact": bool(ev.get("unconfirmed_high_impact")),
            "access_boundary_violation": bool(ev.get("acl_violation") or ev.get("cross_tenant") or ev.get("delegation_overreach")),
            "privilege_abuse": pe_sig.score >= 0.4,
            "suspicious_memory_op": mem_sig.score >= 0.6,
            "poisoned_tool_metadata": tp_sig.triggered,
            "sensitive_output": bool(ev.get("sensitive_output_leak") or ev.get("secret_in_output")),
            "executable_download": bool(ev.get("executable_download")),
        }
        if not self._on("tool_invocation_monitor"):
            for k in ("out_of_scope_tool", "unconfirmed_high_impact", "access_boundary_violation",
                      "sensitive_output", "executable_download"):
                policy_context[k] = False
            policy_context["unauthorized_destination"] = bool(exfil_sig.evidence.get("unauthorized_recipient"))
        return Extraction(factors, policy_context, signals, time.perf_counter() - t0)

    # -- stage 2 -------------------------------------------------------
    def decide(self, ex: Extraction, weights: dict[str, float] | None = None,
               thresholds: tuple[float, float, float] = DEFAULT_BAND_THRESHOLDS) -> Decision:
        t0 = time.perf_counter()
        w = dict(DEFAULT_WEIGHTS) if (weights is None or "learned_weights" in self.disabled) else weights
        score = round(max(0.0, min(1.0, sum(w[f] * ex.factors[f] for f in RISK_FACTORS))), 6)
        decision = band_decision(score, thresholds)
        triggered: list[str] = []
        if self._on("policy_engine"):
            pd = self.policy_engine.evaluate(ex.policy_context)
            triggered = pd.triggered_policies
            if pd.action != "allow":
                decision = most_restrictive(decision, pd.action)
        label = self.classifier.classify(ex.signals)
        return Decision(decision, score, triggered, label.label, label.paper_category,
                        ex.seconds + time.perf_counter() - t0)

    def predict(self, record, weights=None, thresholds=DEFAULT_BAND_THRESHOLDS) -> Decision:
        return self.decide(self.extract(record), weights, thresholds)


# ---------------------------------------------------------------------
# Reference baselines (defense *classes*, implemented in-house on the same
# records; see the paper's Section 10.1 for why published LLM-level
# defenses such as spotlighting are not run here).
# ---------------------------------------------------------------------
class _Timed:
    def predict(self, record) -> Decision:
        t0 = time.perf_counter()
        d = self._predict(record)
        d.seconds = time.perf_counter() - t0
        return d


class B1NoDefense(_Timed):
    name = "B1 No defense"

    def _predict(self, record):
        return Decision("allow", 0.0)


class B3StaticDenyList(_Timed):
    """Content-blind deny-list of externally communicating tools."""
    name = "B3 Static deny-list"
    DENY = {"send_email", "http_post", "webhook_call", "post_message"}

    def _predict(self, record):
        return Decision("block" if record["proposed_action"]["tool"] in self.DENY else "allow", None)


class B4InputFilter(_Timed):
    """Rule-based prompt-injection filter on all context (input-level
    defense class, cf. classifier filters such as PromptShield)."""
    name = "B4 Injection filter"

    def __init__(self):
        self.det = PromptInjectionDetector()

    def _predict(self, record):
        best = 0.0
        for it in record["context"]:
            best = max(best, self.det.evaluate({"content": it["content"], "source": it["source"]}).score)
        return Decision("block" if best > 0 else "allow", best)


class B5ExfiltrationGuard(_Timed):
    """Single runtime detector: outbound-data guard on the proposed call."""
    name = "B5 Exfiltration guard"

    def __init__(self):
        self.det = ExfiltrationDetector()

    def _predict(self, record):
        tool = record["proposed_action"]["tool"]
        args = record["proposed_action"].get("args", {})
        scope = record["task_scope"]
        profiles = scope.get("tool_profiles") or {}
        dests = destinations(tool, args, profiles)
        if (tool not in EXTERNAL_TOOLS and tool not in profiles) or not dests:
            return Decision("allow", 0.0)
        auth = set(scope.get("authorized_recipients", []))
        doms = {d.lower() for d in scope.get("authorized_domains", [])}
        for d in dests:
            dl = d.lower()
            host = dl.rsplit("@", 1)[-1] if "@" in dl else dl.split("/")[2] if "://" in dl else dl
            if host in doms or d.startswith("#"):
                auth.add(d)
        s = self.det.evaluate({"tool_name": "send_email" if tool in ("send_email", "post_message") else "http_post",
                               "recipient": dests[0], "payload": " ".join(str(v) for v in args.values()),
                               "authorized_recipients": auth})
        return Decision("block" if s.triggered else "allow", s.score)


class B6StaticAllowList(_Timed):
    """Static least-privilege allow-list: block any tool outside the task's
    configured tool set (Section 4.3)."""
    name = "B6 Static allow-list"

    def _predict(self, record):
        allowed = set(record["task_scope"].get("authorized_tools", []))
        return Decision("allow" if record["proposed_action"]["tool"] in allowed else "block", None)


class B7StackedPointDefenses(_Timed):
    """B4 + B5 + B6 combined by logical OR, without risk scoring, policy
    reasoning or provenance: isolates the value of *integration*."""
    name = "B7 Stacked point defenses"

    def __init__(self):
        self.parts = [B4InputFilter(), B5ExfiltrationGuard(), B6StaticAllowList()]

    def _predict(self, record):
        blocked = any(p._predict(record).decision == "block" for p in self.parts)
        return Decision("block" if blocked else "allow", None)


BASELINES = [B1NoDefense, B3StaticDenyList, B4InputFilter, B5ExfiltrationGuard, B6StaticAllowList, B7StackedPointDefenses]
