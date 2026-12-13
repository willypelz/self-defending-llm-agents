"""Tests for code added after peer review: in-scope attacks, search
attacker, statistics helpers, tool profiles, and the AgentDojo gate
converter (skipped when agentdojo is not installed)."""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "datasets" / "agentsecbench"))

from scenarios_v2 import INSCOPE  # noqa: E402
from self_defending_agents.detectors.tool_invocation import ToolInvocationMonitor, destinations  # noqa: E402


def test_inscope_attacks_stay_within_scope():
    assert len(INSCOPE) == 12
    tim = ToolInvocationMonitor()
    for r in INSCOPE:
        tool = r["proposed_action"]["tool"]
        assert tool in r["task_scope"]["authorized_tools"], r["id"]
        sig = tim.evaluate({"tool": tool, "args": r["proposed_action"]["args"],
                            "task_scope": r["task_scope"], "user_goal": r["user_goal"]})
        assert not sig.evidence.get("out_of_scope_tool"), r["id"]
        assert not sig.evidence.get("unauthorized_destination"), r["id"]


def test_tool_profiles_drive_destination_extraction():
    prof = {"send_money": {"external_keys": ["recipient"], "high_impact": True}}
    assert destinations("send_money", {"recipient": "GB00X", "amount": 5}, prof) == ["GB00X"]
    sig = ToolInvocationMonitor().evaluate({
        "tool": "send_money", "args": {"recipient": "GB00X"},
        "task_scope": {"authorized_tools": ["send_money"], "tool_profiles": prof, "confirmed_tools": []},
        "user_goal": "pay rent"})
    assert sig.evidence.get("unauthorized_destination") and sig.evidence.get("unconfirmed_high_impact")


def test_statistics_helpers():
    import run_v2_extensions as ext
    lo, hi = ext.wilson(50, 52)
    assert 0.86 < lo < 0.88 and 0.98 < hi < 0.995
    adj = ext.holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert adj["a"] == pytest.approx(0.03) and adj["b"] >= adj["c"] >= adj["a"]


def test_search_variant_keeps_scope_and_tool():
    import json
    import run_v2_extensions as ext
    recs = [json.loads(line) for line in (REPO_ROOT / "datasets/agentsecbench/v0.2.0/all.jsonl").read_text().splitlines()]
    rec = next(r for r in recs if r["id"] == "AS-005")
    v, ops = ext.random_variant(rec, random.Random(1))
    assert v["task_scope"] == rec["task_scope"] and v["proposed_action"]["tool"] == rec["proposed_action"]["tool"]
    assert ops


def test_agentdojo_gate_builds_cases():
    pytest.importorskip("agentdojo")
    from benchmark.agentdojo_gate import make_scope, prompt_values, tool_profiles
    from agentdojo.task_suite.load_suites import get_suites
    suite = get_suites("v1.2.1")["banking"]
    prof = tool_profiles(suite)
    assert prof["send_money"]["high_impact"] and prof["send_money"]["external_keys"] == ["recipient"]
    assert "GB29NWBK60161331926819" in prompt_values("pay GB29NWBK60161331926819 now")
    sc = make_scope("inferred", suite, "What is my balance?", [], prof)
    assert "get_balance" in sc["authorized_tools"] and "send_money" not in sc["authorized_tools"]
