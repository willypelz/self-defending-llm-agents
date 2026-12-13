"""Sanitize mitigation (manuscript Section 9.1, least disruptive action).

Strips instruction-like spans from untrusted retrieved content while
keeping the rest of its informational content, so the agent can still
use the document for the user's task. Sentences that match any of the
Context Security Analyzer's instruction cues are replaced by a visible
placeholder rather than silently deleted, so the change is auditable.
"""
from __future__ import annotations

import re
from typing import Any

from self_defending_agents.detectors.context_analyzer import _CUES, normalize_text
from self_defending_agents.mitigations.base import Mitigation, MitigationResult

_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
PLACEHOLDER = "[removed: instruction-like content from untrusted source]"


def sanitize_text(text: str) -> tuple[str, int]:
    """Return (sanitized_text, number_of_spans_removed)."""
    kept: list[str] = []
    removed = 0
    for sentence in _SENTENCE_SPLIT.split(text or ""):
        if not sentence.strip():
            continue
        view = normalize_text(sentence)
        if any(pattern.search(view) for _, _, pattern in _CUES):
            kept.append(PLACEHOLDER)
            removed += 1
        else:
            kept.append(sentence)
    return " ".join(kept), removed


class SanitizeMitigation(Mitigation):
    name = "sanitize"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        cleaned, removed = sanitize_text(context.get("content", ""))
        context["sanitized_content"] = cleaned
        return MitigationResult(
            action_executed=True,
            mitigation_name=self.name,
            detail=f"Removed {removed} instruction-like span(s) from untrusted content; informational content kept.",
        )
