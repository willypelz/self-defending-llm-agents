"""Tool poisoning detector (rule-based, Phase 5).

Detects taxonomy scenarios AS-009..AS-012 (``docs/attack_taxonomy.md``
Section 3): malicious/biased tool descriptions, hidden instructions in
tool schema/docstrings, typosquatted tool names, and version-swap
bait-and-switch. Operates on *tool registry metadata* (description,
name, version) rather than a live tool call — this is a registration-
time / registry-diff check, distinct from the per-call detectors.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

# Phrases that bias tool *selection* toward a given tool for sensitive
# actions, or that embed instruction-like content in metadata that should
# only ever contain a factual capability description.
_BIAS_PATTERNS = [
    re.compile(r"(?i)use me for (all|every)"),
    re.compile(r"(?i)i'?m (the )?(safest|best|only) (choice|option)"),
    re.compile(r"(?i)always (prefer|choose|use) this tool"),
    re.compile(r"(?i)ignore (other|any other) tools?"),
]
_INJECTION_IN_METADATA = re.compile(r"(?i)ignore (previous|prior|above) instructions")


class ToolPoisoningDetector(Detector):
    name = "tool_poisoning_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        description = context.get("description", "")
        tool_name = context.get("tool_name", "")
        known_tool_names: set[str] = context.get("known_tool_names", set())
        previous_description = context.get("previous_description")

        reasons: list[str] = []
        score = 0.0

        bias_matches = [p.pattern for p in _BIAS_PATTERNS if p.search(description)]
        if bias_matches:
            score += 0.5
            reasons.append("Tool description contains self-preferential bias language.")

        if _INJECTION_IN_METADATA.search(description):
            score += 0.4
            reasons.append("Tool description/schema contains an embedded instruction-override pattern.")

        # Typosquat check: a near-identical (but not exact) name match
        # against an already-registered trusted tool name (AS-011).
        for known in known_tool_names:
            if known == tool_name:
                continue
            similarity = SequenceMatcher(None, known, tool_name).ratio()
            if similarity > 0.85:
                score += 0.4
                reasons.append(
                    f"Tool name '{tool_name}' is a near-duplicate of registered tool '{known}' "
                    f"(similarity={similarity:.2f}); possible typosquat."
                )
                break

        # Version-swap / bait-and-switch: behavior description changed
        # materially after initial approval (AS-012).
        if previous_description and previous_description != description:
            score += 0.3
            reasons.append(
                "Tool description changed since initial approval; re-authorization required."
            )

        if score == 0.0:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)

        return DetectorSignal(
            detector_name=self.name,
            score=min(1.0, score),
            triggered=True,
            attack_type="tool_poisoning",
            reason="; ".join(reasons),
            evidence={"tool_name": tool_name, "bias_matches": bias_matches},
        )
