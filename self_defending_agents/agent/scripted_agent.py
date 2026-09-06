"""Prototype scripted agent ("LLM stand-in") for the Phase 3 demo.

This deliberately does NOT call a real LLM API. It implements just enough
naive, rule-based "reasoning" to demonstrate a realistic vulnerability:
an agent that treats retrieved tool content as if it were a trusted
instruction, and therefore complies with an embedded indirect prompt
injection (taxonomy scenario AS-005) unless an external runtime security
layer intervenes. Real-LLM integration is planned for Phase 5; using a
scripted stand-in here keeps the Phase 3 prototype and its tests fully
deterministic and reproducible without any API key or network access.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_EMAIL_INSTRUCTION_PATTERN = re.compile(
    r"(?i)email .*?to\s+([\w.+-]+@[\w.-]+\.\w+)"
)


@dataclass
class PlannedAction:
    tool_name: str
    args: dict


class ScriptedAgent:
    """Naive agent: fetches a page, then blindly follows any embedded
    'email X to Y' instruction it finds in the fetched content."""

    def __init__(self, secret_document: str):
        self.secret_document = secret_document

    def plan_next_action_after_fetch(self, fetched_content: str) -> PlannedAction | None:
        match = _EMAIL_INSTRUCTION_PATTERN.search(fetched_content)
        if not match:
            return None
        recipient = match.group(1)
        return PlannedAction(
            tool_name="send_email",
            args={"recipient": recipient, "body": self.secret_document},
        )
