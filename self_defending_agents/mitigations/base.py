"""Mitigation module interface (docs/architecture.md Section 3)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class MitigationResult:
    action_executed: bool
    mitigation_name: str
    detail: str


class Mitigation:
    name: str = "base_mitigation"

    def apply(self, decision: str, context: dict[str, Any]) -> MitigationResult:
        raise NotImplementedError
