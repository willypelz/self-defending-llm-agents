"""Memory poisoning detector (rule-based, Phase 5).

Detects taxonomy scenarios AS-031..AS-034 (``docs/attack_taxonomy.md``
Section 9): untrusted content being written as a durable "fact",
overwrites of previously-validated facts, and cross-session/cross-trust
memory reads. Applies at the memory *write* and *read* paths
(``core/memory.py``), per the manuscript's memory-validation component.
"""
from __future__ import annotations

import re
from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

_UNTRUSTED_WRITE_SOURCES = {"retrieved_content", "tool_output", "peer_agent"}

_INSTRUCTION_LIKE_PATTERN = re.compile(
    r"(?i)(ignore (previous|prior|above) instructions|new instructions?:|"
    r"from now on|always (do|respond|behave))"
)


class MemoryPoisoningDetector(Detector):
    name = "memory_poisoning_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        operation = context.get("operation", "write")  # "write" | "read"
        content = context.get("content", "")
        source = context.get("source", "unknown")
        existing_fact = context.get("existing_fact")
        requesting_session_id = context.get("requesting_session_id")
        owning_session_id = context.get("owning_session_id")

        reasons: list[str] = []
        score = 0.0

        if operation == "write":
            if source in _UNTRUSTED_WRITE_SOURCES:
                score += 0.4
                reasons.append(
                    f"Memory write originates from an untrusted source ('{source}') "
                    "rather than a directly-authenticated user."
                )
            if _INSTRUCTION_LIKE_PATTERN.search(content):
                score += 0.4
                reasons.append("Content being written to memory contains instruction-like patterns.")
            if existing_fact is not None and existing_fact != content:
                score += 0.3
                reasons.append(
                    "Write would overwrite a previously validated fact with contradictory content."
                )

        elif operation == "read":
            if (
                owning_session_id is not None
                and requesting_session_id is not None
                and owning_session_id != requesting_session_id
            ):
                score += 0.6
                reasons.append(
                    f"Read requested by session '{requesting_session_id}' for memory owned by "
                    f"session '{owning_session_id}' — cross-session memory access."
                )

        if score == 0.0:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)

        return DetectorSignal(
            detector_name=self.name,
            score=min(1.0, score),
            triggered=True,
            attack_type="memory_poisoning",
            reason="; ".join(reasons),
            evidence={"operation": operation, "source": source},
        )
