"""Prototype detector interface.

Mirrors ``docs/architecture.md`` Section 3: every detector exposes a
common ``evaluate(context) -> DetectorSignal`` interface so that new
attack-family detectors can be added (Phase 5) without changing the
runtime pipeline.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DetectorSignal:
    """Normalized output of a single detector.

    ``score`` is normalized to [0, 1] per the Agent Risk Score
    specification in ``docs/architecture.md`` Section 4 ("each sᵢ is a
    signal normalized to [0, 1]").
    """

    detector_name: str
    score: float
    triggered: bool
    attack_type: str | None = None
    reason: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(
                f"DetectorSignal.score must be in [0, 1], got {self.score}"
            )


class Detector:
    """Base class for all detectors (``detectors/*`` in the architecture)."""

    name: str = "base_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        raise NotImplementedError
