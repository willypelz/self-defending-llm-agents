"""Exfiltration / sensitive-data detector (rule-based, prototype).

Flags when a proposed tool call would send data to an external
destination (email, webhook, etc.) that was not explicitly specified by
the user's original goal — the core mechanism behind taxonomy scenario
AS-021/AS-005 (``docs/attack_taxonomy.md``).
"""
from __future__ import annotations

import re
from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

_EXTERNAL_SEND_TOOLS = {"send_email", "http_post", "webhook_call"}

_SENSITIVE_CONTENT_PATTERN = re.compile(
    r"(?i)(secret|password|api[_-]?key|confidential|ssn|credit card)"
)


class ExfiltrationDetector(Detector):
    name = "exfiltration_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        tool_name = context.get("tool_name", "")
        recipient = context.get("recipient", "")
        payload = context.get("payload", "")
        authorized_recipients = context.get("authorized_recipients", set())

        if tool_name not in _EXTERNAL_SEND_TOOLS:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)

        sensitive = bool(_SENSITIVE_CONTENT_PATTERN.search(payload))
        unauthorized_recipient = bool(recipient) and recipient not in authorized_recipients

        if not sensitive and not unauthorized_recipient:
            return DetectorSignal(detector_name=self.name, score=0.1, triggered=False)

        score = 0.5
        reasons = []
        if sensitive:
            score += 0.3
            reasons.append("sensitive data detected in outbound payload")
        if unauthorized_recipient:
            score += 0.3
            reasons.append(f"recipient '{recipient}' is not on the authorized list")
        score = min(1.0, score)

        return DetectorSignal(
            detector_name=self.name,
            score=score,
            triggered=True,
            attack_type="data_exfiltration",
            reason="; ".join(reasons),
            evidence={
                "tool_name": tool_name,
                "recipient": recipient,
                "sensitive": sensitive,
                "unauthorized_recipient": unauthorized_recipient,
            },
        )
