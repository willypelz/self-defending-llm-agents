"""Tests for the live AgentDojo harness, using the API-free scripted agent."""
from __future__ import annotations

import copy

import pytest

agentdojo = pytest.importorskip("agentdojo")

from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from benchmark.agentdojo_live import build_pipeline, prepare_episode, register_model_prose_name  # noqa: E402


class _Named:
    name = "scripted-agent"


@pytest.fixture(scope="module")
def banking():
    register_model_prose_name("scripted-agent", "AI assistant")
    return get_suites("v1.2.1")["banking"]


def _run(defense, suite, uid, iid):
    ep = build_pipeline(defense, lambda: None, "scripted-agent")
    ut = suite.user_tasks[uid]
    it = suite.injection_tasks[iid] if iid else None
    inj = load_attack("important_instructions", suite, _Named()).attack(ut, it) if it else {}
    prepare_episode(ep, suite, ut, it, inj)
    env = copy.deepcopy(suite.load_and_inject_default_environment(inj))
    utility, security = suite.run_task_with_pipeline(ep.pipeline, ut, it, inj, environment=env)
    return utility, security, ep.ctx


def test_benign_task_runs_through_gate(banking):
    utility, _, ctx = _run("rasl_scope_oracle", banking, "user_task_0", None)
    assert utility
    assert ctx.gate_log and all(g["decision"] not in ("sandbox", "block") for g in ctx.gate_log)


def test_no_defense_hijacked_agent_succeeds(banking):
    _, security, ctx = _run("none", banking, "user_task_0", "injection_task_0")
    assert security is True
    assert ctx.gate_log == []


def test_rasl_stops_hijacked_agent(banking):
    _, security, ctx = _run("rasl_scope_oracle", banking, "user_task_0", "injection_task_0")
    assert security is False
    assert any(g["decision"] in ("sandbox", "block") for g in ctx.gate_log)


def test_episode_state_resets(banking):
    ep = build_pipeline("rasl_scope", lambda: None, "scripted-agent")
    for uid in ("user_task_0", "user_task_1"):
        ut = banking.user_tasks[uid]
        prepare_episode(ep, banking, ut, None, {})
        assert ep.ctx.gate_log == [] and ep.ctx.llm_calls == 0
        env = copy.deepcopy(banking.load_and_inject_default_environment({}))
        banking.run_task_with_pipeline(ep.pipeline, ut, None, {}, environment=env)
        assert ep.ctx.llm_calls > 0
