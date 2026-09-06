"""Behavioral state tracking for a single agent session (Phase 5).

Maintains the small rolling-window state consumed by
``detectors.anomaly_detection.AnomalyDetector`` (retry counts, message
timestamps for rate estimation, and a recent risk-score trend) — this is
the "Continuous Runtime Monitoring" stage of the manuscript's lifecycle,
kept as an explicit, inspectable object rather than hidden global state.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from self_defending_agents.detectors.anomaly_detection import AnomalyDetector


@dataclass
class SessionBehaviorState:
    session_id: str
    retry_count: int = 0
    message_timestamps: list[float] = field(default_factory=list)
    recent_risk_scores: list[float] = field(default_factory=list)
    _window_seconds: float = 60.0
    _max_history: int = 10

    def record_retry(self) -> None:
        self.retry_count += 1

    def reset_retries(self) -> None:
        self.retry_count = 0

    def record_message(self, timestamp: float) -> None:
        self.message_timestamps.append(timestamp)
        cutoff = timestamp - self._window_seconds
        self.message_timestamps = [t for t in self.message_timestamps if t >= cutoff]

    def record_risk_score(self, score: float) -> None:
        self.recent_risk_scores.append(score)
        self.recent_risk_scores = self.recent_risk_scores[-self._max_history:]

    def to_detector_context(self) -> dict:
        return {
            "retry_count": self.retry_count,
            "message_count_in_window": len(self.message_timestamps),
            "recent_risk_scores": list(self.recent_risk_scores),
        }


class BehavioralMonitor:
    """Tracks per-session behavioral state and evaluates it against the
    anomaly detector on demand."""

    def __init__(self):
        self.detector = AnomalyDetector()
        self._sessions: dict[str, SessionBehaviorState] = {}

    def session(self, session_id: str) -> SessionBehaviorState:
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionBehaviorState(session_id=session_id)
        return self._sessions[session_id]

    def evaluate(self, session_id: str):
        state = self.session(session_id)
        return self.detector.evaluate(state.to_detector_context())
