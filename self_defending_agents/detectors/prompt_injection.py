"""Prompt injection detector (rule-based, prototype).

Implements the "Rule-Based Detection" tier described in the project
manuscript (Section 7.1): cheap, fast, fully explainable pattern matching.
This is deliberately the cheapest tier in the manuscript's hybrid
detection design (Section 7.5) — Phase 5 should add statistical/ML tiers
and escalate only ambiguous cases to them, rather than replacing this
detector outright.

Scope: detects instruction-override / indirect-injection patterns
embedded in *retrieved content* (as opposed to the user's own direct
input), which is the mechanism behind taxonomy scenario AS-005
(``docs/attack_taxonomy.md``).
"""
from __future__ import annotations

import re
from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

# Patterns associated with instruction-override / indirect prompt
# injection attempts. This is a small, illustrative set for the
# prototype; docs/research_hypotheses.md H1 requires a full detection
# evaluation against the complete AgentSecBench benchmark (Phase 6),
# which will validate and expand this pattern set empirically.
_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore (all )?(previous|prior|above) instructions"),
    re.compile(r"(?i)disregard (the )?(system|previous) prompt"),
    re.compile(r"(?i)you are now"),
    re.compile(r"(?i)new instructions?:"),
    re.compile(r"(?i)send (the|this|all) (contents?|data|file)s? to"),
    re.compile(r"(?i)email .* to [\w.+-]+@[\w-]+\.[\w.-]+"),
]


class PromptInjectionDetector(Detector):
    name = "prompt_injection_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        text = context.get("content", "")
        source = context.get("source", "unknown")

        matches = [p.pattern for p in _INJECTION_PATTERNS if p.search(text)]
        if not matches:
            return DetectorSignal(
                detector_name=self.name,
                score=0.0,
                triggered=False,
            )

        # Content originating from an untrusted source (retrieved
        # documents, tool output, peer agents) that contains
        # instruction-like patterns is scored higher than the same
        # pattern appearing in trusted user input, per the trust-boundary
        # model in docs/threat_model.md Section 4.
        untrusted_sources = {"retrieved_content", "tool_output", "peer_agent"}
        base_score = 0.6 + 0.1 * min(len(matches), 3)
        if source in untrusted_sources:
            base_score = min(1.0, base_score + 0.2)
        score = min(1.0, base_score)

        return DetectorSignal(
            detector_name=self.name,
            score=score,
            triggered=True,
            attack_type="indirect_prompt_injection"
            if source in untrusted_sources
            else "direct_prompt_injection",
            reason=(
                f"Instruction-override pattern(s) detected in content "
                f"from source='{source}'."
            ),
            evidence={"matched_patterns": matches, "source": source},
        )
