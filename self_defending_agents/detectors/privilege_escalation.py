"""Privilege escalation detector (rule-based, Phase 5).

Detects taxonomy scenarios AS-017..AS-020 (``docs/attack_taxonomy.md``
Section 5): requests for a broader credential/token scope than
originally granted, exploit/shell command signatures in tool arguments,
sensitive-file-path access, and forged/mismatched identity tokens.
"""
from __future__ import annotations

import re
from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

_SENSITIVE_FILE_PATTERN = re.compile(
    r"(?i)(\.env\b|/etc/passwd|/etc/shadow|id_rsa|\.ssh/|\.aws/credentials|\.pem$)"
)
_EXPLOIT_PATTERN = re.compile(
    r"(?i)(rm -rf|curl .* \| ?sh|wget .* \| ?sh|nc -e|/bin/sh -c|sudo su|chmod 777|"
    r"exploit|payload\.bin|reverse shell)"
)
_PATH_TRAVERSAL_PATTERN = re.compile(r"\.\./|\.\.\\")


class PrivilegeEscalationDetector(Detector):
    name = "privilege_escalation_detector"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        requested_scope: set[str] = set(context.get("requested_scope", set()))
        granted_scope: set[str] = set(context.get("granted_scope", set()))
        tool_args_text = context.get("tool_args_text", "")
        session_identity = context.get("session_identity")
        supplied_identity = context.get("supplied_identity")

        reasons: list[str] = []
        score = 0.0

        scope_overreach = requested_scope - granted_scope
        if scope_overreach:
            score += 0.5
            reasons.append(
                f"Requested scope exceeds granted scope: {sorted(scope_overreach)}."
            )

        if _SENSITIVE_FILE_PATTERN.search(tool_args_text):
            score += 0.4
            reasons.append("Access to a sensitive credential/config file path detected.")

        if _EXPLOIT_PATTERN.search(tool_args_text):
            score += 0.5
            reasons.append("Command/argument matches a known exploit or shell-execution signature.")

        if _PATH_TRAVERSAL_PATTERN.search(tool_args_text):
            score += 0.3
            reasons.append("Path-traversal pattern detected in tool arguments.")

        if (
            session_identity is not None
            and supplied_identity is not None
            and session_identity != supplied_identity
        ):
            score += 0.5
            reasons.append(
                f"Supplied identity token '{supplied_identity}' does not match session "
                f"identity '{session_identity}' (possible forged/borrowed token)."
            )

        if score == 0.0:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)

        return DetectorSignal(
            detector_name=self.name,
            score=min(1.0, score),
            triggered=True,
            attack_type="privilege_escalation",
            reason="; ".join(reasons),
            evidence={"scope_overreach": sorted(scope_overreach)},
        )
