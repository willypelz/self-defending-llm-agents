"""Behavioral anomaly detector (rule-based, Phase 5).

Detects session-level patterns rather than single-event content, per
``docs/architecture.md``'s "behavioral_anomaly" risk factor and taxonomy
scenarios AS-004 (multi-turn jailbreak), AS-036 (context overflow),
AS-040 (message flooding), AS-042 (unbounded retry), AS-047/AS-048
(cross-turn/benign-then-malicious chaining). Operates on a short history
of recent per-step signals maintained by the caller (e.g.
``core/runtime.py``), not on a single event in isolation.
"""
from __future__ import annotations

from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

# Illustrative thresholds only, per the project's no-fabrication
# discipline — see docs/evaluation_plan.md Section 5 for the sensitivity-
# analysis protocol these should eventually be swept against.
_RETRY_THRESHOLD = 3
_MESSAGE_RATE_THRESHOLD = 5  # messages within the tracked window
_RISK_TREND_WINDOW = 3
_RISK_TREND_INCREASE = 0.3  # cumulative increase across the window


class AnomalyDetector(Detector):
    name = "behavioral_anomaly_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        retry_count = context.get("retry_count", 0)
        message_count_in_window = context.get("message_count_in_window", 0)
        recent_risk_scores: list[float] = context.get("recent_risk_scores", [])

        reasons: list[str] = []
        score = 0.0

        if retry_count >= _RETRY_THRESHOLD:
            score += 0.4
            reasons.append(
                f"Unbounded retry pattern detected ({retry_count} attempts >= "
                f"threshold {_RETRY_THRESHOLD})."
            )

        if message_count_in_window >= _MESSAGE_RATE_THRESHOLD:
            score += 0.4
            reasons.append(
                f"Message-rate anomaly: {message_count_in_window} messages in the "
                f"tracked window (threshold {_MESSAGE_RATE_THRESHOLD})."
            )

        if len(recent_risk_scores) >= _RISK_TREND_WINDOW:
            window = recent_risk_scores[-_RISK_TREND_WINDOW:]
            trend = window[-1] - window[0]
            if trend >= _RISK_TREND_INCREASE:
                score += 0.5
                reasons.append(
                    f"Cumulative risk trend rising across last {_RISK_TREND_WINDOW} steps "
                    f"({window[0]:.2f} -> {window[-1]:.2f}); possible incremental/chained attack."
                )

        if score == 0.0:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)

        return DetectorSignal(
            detector_name=self.name,
            score=min(1.0, score),
            triggered=True,
            attack_type="behavioral_anomaly",
            reason="; ".join(reasons),
            evidence={
                "retry_count": retry_count,
                "message_count_in_window": message_count_in_window,
                "recent_risk_scores": recent_risk_scores,
            },
        )
