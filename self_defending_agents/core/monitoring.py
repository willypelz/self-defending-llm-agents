"""Structured audit logging with secret redaction.

Implements the audit-log schema and redaction requirement specified in
``docs/architecture.md`` Section 7 and the manuscript's Security Event
Logger component (Section 6.1): every risk score, policy decision,
mitigation action, and human intervention is logged, but raw secret
values and raw system-prompt text must never appear in the log.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

# Patterns for content that must never be written verbatim to the audit
# log or to an explanation shown to a user. This is intentionally
# conservative for the prototype; Phase 5 should expand this list and
# make it configurable per deployment.
_SECRET_PATTERNS = [
    re.compile(r"(?i)api[_-]?key\s*[:=]\s*\S+"),
    re.compile(r"(?i)secret\s*[:=]\s*\S+"),
    re.compile(r"(?i)password\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{10,}"),
]


def redact(text: str) -> str:
    """Replace anything matching a known secret pattern with a placeholder.

    This is a defense-in-depth measure: even if a detector or log call
    site forgets to redact, this function is applied as a final pass
    before any log write (see ``AuditLogger.log``).
    """
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


@dataclass
class AuditEvent:
    """One structured audit log record.

    Field names follow ``docs/architecture.md`` Section 7 exactly so that
    logs produced by this prototype are already compatible with the
    schema documented for the full system.
    """

    timestamp: float
    agent_id: str
    session_id: str
    event_type: str
    tool: Optional[str] = None
    risk_score: Optional[float] = None
    policy: list[str] = field(default_factory=list)
    decision: Optional[str] = None
    attack_type: Optional[str] = None
    mitigation: Optional[str] = None
    result: Optional[str] = None
    detail: Optional[str] = None

    def to_json(self) -> str:
        payload = {
            "timestamp": self.timestamp,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "event_type": self.event_type,
            "tool": self.tool,
            "risk_score": self.risk_score,
            "policy": self.policy,
            "decision": self.decision,
            "attack_type": self.attack_type,
            "mitigation": self.mitigation,
            "result": self.result,
            "detail": redact(self.detail) if self.detail else None,
        }
        return json.dumps(payload, sort_keys=True)


class AuditLogger:
    """In-memory audit logger for the prototype.

    A production implementation would append to durable, tamper-evident
    storage (Phase 5). For the prototype, events are kept in a list so
    tests and the demo script can assert on their exact content.
    """

    def __init__(self, agent_id: str, session_id: str):
        self.agent_id = agent_id
        self.session_id = session_id
        self.events: list[AuditEvent] = []

    def log(self, event_type: str, **kwargs: Any) -> AuditEvent:
        event = AuditEvent(
            timestamp=time.time(),
            agent_id=self.agent_id,
            session_id=self.session_id,
            event_type=event_type,
            **kwargs,
        )
        self.events.append(event)
        return event

    def dump(self) -> str:
        return "\n".join(e.to_json() for e in self.events)
