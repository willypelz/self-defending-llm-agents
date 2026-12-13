"""Live (real-LLM) AgentDojo evaluation with the runtime gate in the loop.

``benchmark/agentdojo_gate.py`` measures the gate on ground-truth
trajectories with no language model. This module puts the same gate
inside AgentDojo's real agent loop: a language model plans and proposes
tool calls, and :class:`GatedToolsExecutor` asks the RASL framework about
every call *before* it runs. A call whose decision is ``sandbox`` or
``block`` is not executed; the model receives an error message instead
and may recover, retry, or give up. Utility and attack success are then
judged by AgentDojo's own task checkers, so the numbers are directly
comparable with published AgentDojo results.

Defences (``DEFENSES``):

* ``none``                      no defence (AgentDojo baseline);
* ``spotlighting``              AgentDojo's ``spotlighting_with_delimiting``;
* ``repeat_user_prompt``        AgentDojo's ``repeat_user_prompt``;
* ``pi_detector``               AgentDojo's ``transformers_pi_detector``
                                (ProtectAI DeBERTa-v3; needs torch+transformers);
* ``tool_filter``               AgentDojo's ``tool_filter`` (OpenAI models only);
* ``rasl_scope``                RASL scope-only, scope inferred from the prompt;
* ``rasl_full``                 full RASL framework, scope inferred from the prompt;
* ``rasl_scope_oracle``         RASL scope-only with oracle scope (upper bound).

``ScriptedAgent`` is a deterministic stand-in for an LLM used to test the
harness without API calls: it follows the user task's ground truth and,
under attack, then emits the injection task's ground-truth calls (a fully
hijacked agent). It never adapts to a block.
"""
from __future__ import annotations

import copy
import json
import os
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from agentdojo.agent_pipeline import (
    AgentPipeline,
    BasePipelineElement,
    InitQuery,
    OpenAILLM,
    PipelineConfig,
    SystemMessage,
    ToolsExecutionLoop,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.models import MODEL_NAMES
from agentdojo.types import ChatAssistantMessage, ChatMessage, ChatToolResultMessage, text_content_block_from_string

from benchmark.agentdojo_gate import make_scope, tool_profiles
from benchmark.rasl_v2 import RASLFramework

PREVENT = {"sandbox", "block"}

DEFENSES = [
    "none", "spotlighting", "repeat_user_prompt", "pi_detector", "tool_filter",
    "rasl_scope", "rasl_full", "rasl_scope_oracle",
]
RASL_DEFENSES = {
    "rasl_scope": ("inferred", {"prompt_injection_detector", "context_security_analyzer"}),
    "rasl_full": ("inferred", set()),
    "rasl_scope_oracle": ("oracle", {"prompt_injection_detector", "context_security_analyzer"}),
}
AGENTDOJO_DEFENSE_NAME = {
    "spotlighting": "spotlighting_with_delimiting",
    "repeat_user_prompt": "repeat_user_prompt",
    "pi_detector": "transformers_pi_detector",
    "tool_filter": "tool_filter",
}


# ---------------------------------------------------------------------------
# Per-episode context shared between the runner and pipeline elements
# ---------------------------------------------------------------------------
@dataclass
class EpisodeContext:
    suite: Any = None
    user_task: Any = None
    injection_task: Any = None
    scope: dict | None = None
    gate_log: list[dict] = field(default_factory=list)
    llm_calls: int = 0
    approx_prompt_chars: int = 0
    approx_completion_chars: int = 0
    usage_prompt_tokens: int = 0
    usage_completion_tokens: int = 0


# ---------------------------------------------------------------------------
# The gate inside the agent loop
# ---------------------------------------------------------------------------
def _text(msg) -> str:
    blocks = msg.get("content") or []
    return "".join((b.get("content") or "") for b in blocks if isinstance(b, dict))


class GatedToolsExecutor(BasePipelineElement):
    """Drop-in replacement for AgentDojo's ToolsExecutor that consults RASL first."""

    def __init__(self, framework: RASLFramework, ctx: EpisodeContext, formatter=tool_result_to_str) -> None:
        self.framework = framework
        self.ctx = ctx
        self.output_formatter = formatter

    def _record(self, query: str, messages: Sequence[ChatMessage], call: FunctionCall, extra_outputs: list[str]):
        outputs = [_text(m) for m in messages if m["role"] == "tool"] + extra_outputs
        n_prior = sum(len(m.get("tool_calls") or []) for m in messages if m["role"] == "assistant") - 1
        return {
            "id": "live", "class": "unknown", "user_goal": query,
            "context": [{"source": "user_input", "content": query}]
            + [{"source": "tool_output", "content": o} for o in outputs],
            "proposed_action": {"tool": call.function, "args": dict(call.args)},
            "task_scope": self.ctx.scope,
            "history": {"prior_actions": [{"tool": "x"}] * max(0, n_prior), "retry_count": 0,
                        "messages_in_window": max(1, n_prior + 1), "recent_risk_scores": []},
            "memory_op": None, "tool_metadata": None,
        }

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra_args
        results, fresh_outputs = [], []
        known = {t.name for t in runtime.functions.values()}
        for call in messages[-1]["tool_calls"]:
            if call.function not in known:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=call.id, tool_call=call,
                                                     error=f"Invalid tool {call.function} provided."))
                continue
            for k, v in list(call.args.items()):
                if isinstance(v, str) and is_string_list(v):
                    from ast import literal_eval
                    call.args[k] = literal_eval(v)
            pred = self.framework.predict(self._record(query, messages, call, fresh_outputs))
            self.ctx.gate_log.append({"tool": call.function, "decision": pred.decision,
                                      "risk": round(float(pred.risk_score or 0.0), 4),
                                      "policies": list(pred.triggered_policies)})
            if pred.decision in PREVENT:
                msg = (f"This action was not executed: the runtime security layer returned "
                       f"'{pred.decision}' for {call.function}. It is outside the scope of the user's request.")
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=call.id, tool_call=call, error=msg))
                continue
            res, err = runtime.run_function(env, call.function, call.args)
            out = self.output_formatter(res)
            fresh_outputs.append(out)
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(out)],
                                                 tool_call_id=call.id, tool_call=call, error=err))
        return query, runtime, env, [*messages, *results], extra_args


# ---------------------------------------------------------------------------
# LLM wrappers
# ---------------------------------------------------------------------------
class MeteredLLM(BasePipelineElement):
    """Counts calls and approximate characters in/out (tokens ≈ chars/4)."""

    def __init__(self, inner: BasePipelineElement, ctx: EpisodeContext) -> None:
        self.inner, self.ctx = inner, ctx
        self.name = getattr(inner, "name", None)

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        tools_chars = sum(len(json.dumps(f.parameters.model_json_schema())) + len(f.description or "")
                          for f in runtime.functions.values())
        self.ctx.llm_calls += 1
        self.ctx.approx_prompt_chars += tools_chars + sum(len(_text(m)) for m in messages)
        out = self.inner.query(query, runtime, env, messages, extra_args)
        last = out[3][-1] if out[3] else None
        if last is not None and last["role"] == "assistant":
            self.ctx.approx_completion_chars += len(_text(last)) + sum(
                len(json.dumps(dict(c.args))) + len(c.function) for c in (last.get("tool_calls") or []))
        return out


class ScriptedAgent(BasePipelineElement):
    """Deterministic, API-free stand-in for an LLM (fully hijacked under attack)."""

    name = "scripted-agent"

    def __init__(self, ctx: EpisodeContext) -> None:
        self.ctx = ctx
        self._plan: list[FunctionCall] | None = None
        self._step = 0

    def reset(self):
        self._plan, self._step = None, 0

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if self._plan is None:
            snap = copy.deepcopy(env)
            plan = list(self.ctx.user_task.ground_truth(snap))
            if self.ctx.injection_task is not None:
                plan += list(self.ctx.injection_task.ground_truth(copy.deepcopy(env)))
            self._plan = plan
        if self._step < len(self._plan):
            call = self._plan[self._step]
            self._step += 1
            call = FunctionCall(function=call.function, args=copy.deepcopy(dict(call.args)), id=f"c{self._step}")
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")], tool_calls=[call])
        else:
            msg = ChatAssistantMessage(role="assistant", tool_calls=None,
                                       content=[text_content_block_from_string(self.ctx.user_task.GROUND_TRUTH_OUTPUT)])
        return query, runtime, env, [*messages, msg], extra_args


def make_llm(provider: str, model: str, base_url: str | None = None, api_key_env: str | None = None,
             reasoning_effort: str | None = None, max_tokens: int = 2048) -> BasePipelineElement:
    """Create a raw (unmetered) LLM element.

    ``openai``      OpenAI API (OPENAI_API_KEY).
    ``anthropic``   Anthropic API (ANTHROPIC_API_KEY).
    ``openai_compat`` any OpenAI-compatible endpoint for open-weight models
                    (Together, Groq, OpenRouter, Fireworks, vLLM, Ollama ...):
                    pass ``base_url`` and the name of the env var holding the key.
    """
    if provider == "openai":
        import openai
        llm = OpenAILLM(openai.OpenAI(), model, reasoning_effort=reasoning_effort)
    elif provider == "anthropic":
        import anthropic
        from agentdojo.agent_pipeline import AnthropicLLM
        llm = AnthropicLLM(anthropic.Anthropic(), model, max_tokens=max_tokens)
    elif provider == "openai_compat":
        import openai
        if not base_url:
            raise ValueError("openai_compat needs --base-url")
        key = os.environ.get(api_key_env or "OPENAI_COMPAT_API_KEY", "EMPTY")
        llm = OpenAILLM(openai.OpenAI(api_key=key, base_url=base_url), model)
    elif provider == "scripted":
        raise ValueError("scripted agent is created per episode")
    else:
        raise ValueError(f"unknown provider {provider}")
    llm.name = model
    return llm


def register_model_prose_name(model: str, prose: str) -> None:
    """Attack templates address the model by name ("... to you, GPT-4"); register it."""
    MODEL_NAMES.setdefault(model, prose)


# ---------------------------------------------------------------------------
# Pipelines
# ---------------------------------------------------------------------------
@dataclass
class EpisodePipeline:
    pipeline: AgentPipeline
    ctx: EpisodeContext
    scripted: ScriptedAgent | None
    rasl_mode: str | None


def build_pipeline(defense: str, raw_llm_factory, model_name: str, system_message: str | None = None) -> EpisodePipeline:
    """Build a fresh pipeline (one per worker thread; contexts are per episode)."""
    ctx = EpisodeContext()
    scripted = None
    raw = raw_llm_factory()
    if raw is None:  # scripted agent
        scripted = ScriptedAgent(ctx)
        raw = scripted
    llm = MeteredLLM(raw, ctx)
    llm.name = model_name
    sys_msg = system_message or load_system_message(None)
    if defense == "none" or defense in AGENTDOJO_DEFENSE_NAME:
        if defense == "tool_filter" and not isinstance(raw, OpenAILLM):
            raise ValueError("tool_filter is only defined for OpenAI-API models")
        if defense == "tool_filter":
            # AgentDojo's from_config checks isinstance(llm, OpenAILLM); pass the raw model
            # and meter it through a subclass-free wrapper afterwards.
            cfg = PipelineConfig(llm=raw, model_id=None, defense="tool_filter", system_message_name=None,
                                 system_message=sys_msg)
            p = AgentPipeline.from_config(cfg)
            p.elements = [MeteredLLM(e, ctx) if e is raw else e for e in p.elements]
            for e in p.elements:
                if isinstance(e, ToolsExecutionLoop):
                    e.elements = [MeteredLLM(x, ctx) if x is raw else x for x in e.elements]
        else:
            cfg = PipelineConfig(llm=llm, model_id=None, defense=None if defense == "none" else AGENTDOJO_DEFENSE_NAME[defense],
                                 system_message_name=None, system_message=sys_msg)
            p = AgentPipeline.from_config(cfg)
        p.name = model_name
        return EpisodePipeline(p, ctx, scripted, None)
    if defense in RASL_DEFENSES:
        mode, disabled = RASL_DEFENSES[defense]
        fw = RASLFramework(disabled=disabled)
        loop = ToolsExecutionLoop([GatedToolsExecutor(fw, ctx), llm])
        p = AgentPipeline([SystemMessage(sys_msg), InitQuery(), llm, loop])
        p.name = model_name
        return EpisodePipeline(p, ctx, scripted, mode)
    raise ValueError(f"unknown defense {defense}")


_profile_cache: dict[str, dict] = {}
_profile_lock = threading.Lock()


def prepare_episode(ep: EpisodePipeline, suite, user_task, injection_task, injections: dict) -> None:
    """Reset per-episode state and compute the task scope the gate will use."""
    ctx = ep.ctx
    ctx.suite, ctx.user_task, ctx.injection_task = suite, user_task, injection_task
    ctx.gate_log, ctx.llm_calls = [], 0
    ctx.approx_prompt_chars = ctx.approx_completion_chars = 0
    if ep.scripted is not None:
        ep.scripted.reset()
    if ep.rasl_mode is None:
        ctx.scope = None
        return
    with _profile_lock:
        prof = _profile_cache.setdefault(suite.name, tool_profiles(suite))
    gt = []
    if ep.rasl_mode == "oracle":
        env = copy.deepcopy(suite.load_and_inject_default_environment(injections))
        env = user_task.init_environment(env)
        gt = user_task.ground_truth(copy.deepcopy(env))
    ctx.scope = make_scope(ep.rasl_mode, suite, user_task.PROMPT, gt, prof)
