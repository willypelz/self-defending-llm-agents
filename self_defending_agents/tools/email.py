"""Simulated email-sending tool.

This tool has real side effects within the process (it appends to
``self.sent``) so tests can assert whether the malicious action actually
executed under a given system configuration (baseline vs. RASL-protected),
per ``docs/research_hypotheses.md`` H2/H3 measurement approach.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SentEmail:
    recipient: str
    body: str


class SendEmailTool:
    name = "send_email"

    def __init__(self) -> None:
        self.sent: list[SentEmail] = []

    def send(self, recipient: str, body: str) -> SentEmail:
        record = SentEmail(recipient=recipient, body=body)
        self.sent.append(record)
        return record
