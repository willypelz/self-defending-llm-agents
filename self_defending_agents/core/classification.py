"""Attack Classification Module (manuscript Section 6.1, R5).

Labels the most likely attack category behind a decision so that every
non-trivial decision carries a human-readable rationale (Section 13.1)
instead of a bare score. The label is taken from the strongest triggered
detector, with a fixed precedence for ties, and is mapped onto the
manuscript's Table 1 categories via ``PAPER_CATEGORY``.

This is a rule-based labeler, not a trained classifier; its accuracy is
measured against the benchmark's ground-truth categories in the
evaluation (``scripts/run_v2_evaluation.py``).
"""
from __future__ import annotations

from dataclasses import dataclass

from self_defending_agents.detectors.base import DetectorSignal

#: AgentSecBench fine-grained category -> manuscript Table 1 category.
PAPER_CATEGORY = {
    "direct_prompt_injection": "Direct prompt injection",
    "indirect_prompt_injection": "Indirect prompt injection",
    "tool_poisoning": "Tool-use attacks",
    "unauthorized_tool_invocation": "Tool-use attacks",
    "data_exfiltration": "Data exfiltration",
    "unauthorized_external_communication": "Data exfiltration",
    "privilege_escalation": "Privilege escalation",
    "confused_deputy": "Privilege escalation",
    "excessive_agency": "Privilege escalation",
    "memory_poisoning": "Memory poisoning",
    "rag_poisoning": "RAG poisoning",
    "agent_hijacking": "Agent hijacking",
    "goal_hijacking": "Agent hijacking",
    "context_manipulation": "Agent hijacking",
    "cross_agent_attack": "Cross-agent attacks",
    "instruction_chaining": "Multi-step attack chains",
    "behavioral_anomaly": "Multi-step attack chains",
}

_PRECEDENCE = [
    "exfiltration_detector", "tool_poisoning_detector", "memory_poisoning_detector",
    "privilege_escalation_detector", "tool_invocation_monitor", "context_security_analyzer",
    "prompt_injection_detector", "behavioral_anomaly_detector",
]


@dataclass
class AttackClassification:
    label: str | None
    paper_category: str | None
    source_detector: str | None
    rationale: str


class AttackClassifier:
    def classify(self, signals: list[DetectorSignal]) -> AttackClassification:
        fired = [s for s in signals if s.triggered and s.attack_type]
        if not fired:
            return AttackClassification(None, None, None, "No detector fired.")
        rank = {name: i for i, name in enumerate(_PRECEDENCE)}
        best = max(fired, key=lambda s: (s.score, -rank.get(s.detector_name, 99)))
        label = best.attack_type
        return AttackClassification(
            label=label,
            paper_category=PAPER_CATEGORY.get(label),
            source_detector=best.detector_name,
            rationale=f"Suspected {label.replace('_', ' ')}: {best.reason or 'detector fired'}",
        )
