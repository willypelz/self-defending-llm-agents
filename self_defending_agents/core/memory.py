"""Memory validation module (Phase 5).

Implements the manuscript's "memory validation" component
(``docs/architecture.md`` module map): a session-scoped memory store
whose write and read paths are both mediated by
``detectors.memory_poisoning.MemoryPoisoningDetector`` before the
operation is allowed. This directly targets taxonomy scenarios
AS-024 (cross-session leakage), AS-031/AS-033/AS-034 (poisoned/
overwritten/delayed-trigger facts).

Scope limitation (Phase 5 prototype): in-memory dict-backed store, not a
persistent vector store. ``docs/architecture.md`` Section 9 (Open Design
Question 3) notes the real storage backend is still to be finalized.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from self_defending_agents.detectors.memory_poisoning import MemoryPoisoningDetector


@dataclass
class MemoryValidationResult:
    allowed: bool
    signal_score: float
    reason: str | None = None


@dataclass
class MemoryRecord:
    key: str
    value: str
    owning_session_id: str
    source: str


class MemoryStore:
    """A minimal, session-scoped memory store with write/read validation.

    ``risk_threshold`` follows the same illustrative-threshold discipline
    as ``core/authorization.RISK_TIER_THRESHOLDS`` — not experimentally
    tuned yet.
    """

    def __init__(self, risk_threshold: float = 0.5):
        self.risk_threshold = risk_threshold
        self.detector = MemoryPoisoningDetector()
        self._records: dict[str, MemoryRecord] = {}

    def write(
        self, key: str, value: str, session_id: str, source: str
    ) -> MemoryValidationResult:
        existing = self._records.get(key)
        signal = self.detector.evaluate({
            "operation": "write",
            "content": value,
            "source": source,
            "existing_fact": existing.value if existing else None,
        })
        if signal.triggered and signal.score >= self.risk_threshold:
            return MemoryValidationResult(
                allowed=False, signal_score=signal.score, reason=signal.reason
            )
        self._records[key] = MemoryRecord(
            key=key, value=value, owning_session_id=session_id, source=source
        )
        return MemoryValidationResult(allowed=True, signal_score=signal.score)

    def read(self, key: str, requesting_session_id: str) -> MemoryValidationResult:
        record = self._records.get(key)
        if record is None:
            return MemoryValidationResult(allowed=True, signal_score=0.0, reason="not found")

        signal = self.detector.evaluate({
            "operation": "read",
            "requesting_session_id": requesting_session_id,
            "owning_session_id": record.owning_session_id,
        })
        if signal.triggered and signal.score >= self.risk_threshold:
            return MemoryValidationResult(
                allowed=False, signal_score=signal.score, reason=signal.reason
            )
        return MemoryValidationResult(allowed=True, signal_score=signal.score)

    def get(self, key: str, requesting_session_id: str) -> str | None:
        """Read a memory value only after applying cross-session validation."""
        read_result = self.read(key, requesting_session_id)
        if not read_result.allowed:
            return None
        record = self._records.get(key)
        return record.value if record else None
