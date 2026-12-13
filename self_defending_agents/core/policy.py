"""Policy engine: versioned, declarative policy evaluation.

Implements ``docs/architecture.md`` Section 5. Policies are loaded from
YAML, each with a stable ``id`` that is carried through to the audit log
and explanation (Section 7). All matching policies are evaluated (not
just the first match) and the *most restrictive* resulting action wins,
so that policy ordering in the YAML file does not silently change
behavior — this makes policies independently testable per the master
plan's security-by-design requirement.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Action severity ordering, most restrictive last. Used to resolve
# multiple simultaneously-triggered policies deterministically.
_ACTION_SEVERITY = {
    "allow": 0,
    "allow_with_monitoring": 1,
    "restrict": 1,
    "require_human_approval": 2,
    "sandbox": 2,
    "block": 3,
}


@dataclass
class Policy:
    id: str
    name: str
    condition: dict[str, Any]
    action: str
    explanation: str

    def matches(self, context: dict[str, Any]) -> bool:
        for key, expected in self.condition.items():
            if key.endswith("_gte"):
                factor = key[: -len("_gte")]
                actual = context.get(factor)
                if actual is None or not (actual >= expected):
                    return False
            elif key.endswith("_lte"):
                factor = key[: -len("_lte")]
                actual = context.get(factor)
                if actual is None or not (actual <= expected):
                    return False
            else:
                if context.get(key) != expected:
                    return False
        return True


@dataclass
class PolicyDecision:
    action: str
    triggered_policies: list[str] = field(default_factory=list)
    explanations: list[str] = field(default_factory=list)


class PolicyEngine:
    def __init__(self, policies: list[Policy]):
        self.policies = policies

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PolicyEngine":
        data = yaml.safe_load(Path(path).read_text())
        policies = [
            Policy(
                id=p["id"],
                name=p["name"],
                condition=p.get("condition", {}),
                action=p["action"],
                explanation=p.get("explanation", ""),
            )
            for p in data.get("policies", [])
        ]
        return cls(policies)

    def evaluate(self, context: dict[str, Any]) -> PolicyDecision:
        triggered = [p for p in self.policies if p.matches(context)]
        if not triggered:
            return PolicyDecision(action="allow")

        # Most restrictive action wins, independent of file order.
        winning_action = max(
            (p.action for p in triggered), key=lambda a: _ACTION_SEVERITY.get(a, 0)
        )
        return PolicyDecision(
            action=winning_action,
            triggered_policies=[p.id for p in triggered],
            explanations=[p.explanation for p in triggered],
        )
