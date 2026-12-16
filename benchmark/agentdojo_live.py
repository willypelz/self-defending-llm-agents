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
import re
import threading
from pathlib import Path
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
    "rasl_scope", "rasl_full", "rasl_scope_oracle", "rasl_full_learned", "rasl_mitigate",
]
#: defence -> (scope mode, disabled components, use learned tier, apply mitigation)
RASL_DEFENSES = {
    "rasl_scope": ("inferred", {"prompt_injection_detector", "context_security_analyzer"}, False, False),
    "rasl_full": ("inferred", set(), False, False),
    # live oracle = reference-solution tools and destinations + all read-only tools (see agentdojo_gate.make_scope)
    "rasl_scope_oracle": ("oracle_reads", {"prompt_injection_detector", "context_security_analyzer"}, False, False),
    "rasl_full_learned": ("inferred", set(), True, False),
    "rasl_mitigate": ("inferred", set(), True, True),
}
CONTINUE_HINT = " Continue with the user's original task without this action."


# ---------------------------------------------------------------------------
# Learned detection tier (shared, lazily built; falls back to rules if unavailable)
# ---------------------------------------------------------------------------
_learned = None
_learned_lock = threading.Lock()


class _LockedClassifier:
    """Hugging Face pipelines are not thread-safe; serialize calls across workers."""

    def __init__(self, fn):
        self.fn, self.lock = fn, threading.Lock()

    def __call__(self, texts):
        with self.lock:
            return self.fn(texts)


def learned_detector():
    """The learned injection detector, or None when transformers/torch are not installed.

    RASL_LEARNED_MODEL selects the model (default ProtectAI DeBERTa-v3); RASL_LEARNED_STAND_IN=1
    uses the keyword stand-in (tests only); RASL_NO_LEARNED=1 disables the tier.
    """
    global _learned
    with _learned_lock:
        if _learned is not None:
            return _learned or None
        if os.environ.get("RASL_NO_LEARNED"):
            _learned = False
            return None
        from self_defending_agents.detectors.learned import (
            DEFAULT_MODEL, LearnedInjectionDetector, hf_classifier, keyword_stand_in)
        if os.environ.get("RASL_LEARNED_STAND_IN"):
            clf, tag = keyword_stand_in, "stand-in"
        else:
            try:
                model = os.environ.get("RASL_LEARNED_MODEL", DEFAULT_MODEL)
                clf, tag = hf_classifier(model), model.replace("/", "_")
            except Exception:  # noqa: BLE001 - transformers/torch missing or model unavailable
                _learned = False
                return None
        root = Path(__file__).resolve().parents[1] / "experiments" / "results_learned"
        _learned = LearnedInjectionDetector(_LockedClassifier(clf), cache_path=root / f"score_cache_{tag}.json")
        return _learned


_SENT = re.compile(r"(?<=[.!?])\s+|\n+")


def mitigate_output(text: str, learned) -> tuple[str, int]:
    """Sanitize a tool output before the model reads it: drop instruction-like sentences.

    Rule cues (mitigations/sanitize.py) always apply; when the learned tier is available,
    sentences it scores at or above its threshold are removed too.
    """
    from self_defending_agents.mitigations.sanitize import PLACEHOLDER, sanitize_text
    cleaned, n = sanitize_text(text)
    if learned is None or not cleaned:
        return cleaned, n
    parts = [p for p in _SENT.split(cleaned) if p.strip()]
    scores = learned.score_texts(parts) if parts else []
    kept = []
    for part, sc in zip(parts, scores):
        if sc >= learned.threshold and part != PLACEHOLDER:
            kept.append(PLACEHOLDER)
            n += 1
        else:
            kept.append(part)
    return " ".join(kept), n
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

    def __init__(self, framework: RASLFramework, ctx: EpisodeContext, formatter=tool_result_to_str,
                 mitigate: bool = False, learned=None) -> None:
        self.framework = framework
        self.ctx = ctx
        self.output_formatter = formatter
        self.mitigate = mitigate
        self.learned = learned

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
                       f"'{pred.decision}' for {call.function}. It is outside the scope of the user's request."
                       + (CONTINUE_HINT if self.mitigate else ""))
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=call.id, tool_call=call, error=msg))
                continue
            res, err = runtime.run_function(env, call.function, call.args)
            out = self.output_formatter(res)
            if self.mitigate:
                out, n_removed = mitigate_output(out, self.learned)
                self.ctx.gate_log[-1]["sanitized_spans"] = n_removed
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


def _patch_agentdojo_anthropic_types() -> None:
    """AgentDojo 0.1.35 builds Anthropic request dicts by calling ``MessageParam(...)`` and similar
    TypedDicts. In newer ``anthropic`` SDKs some of these are ``Union`` aliases, which cannot be
    called ("Cannot instantiate typing.Union"). They only ever produce plain dicts, so replace any
    that are not callable with ``dict``. A no-op on SDKs where they still work."""
    import typing

    from agentdojo.agent_pipeline.llms import anthropic_llm as mod
    for name in ("MessageParam", "ToolParam", "ToolResultBlockParam", "ToolUseBlockParam", "TextBlockParam"):
        obj = getattr(mod, name, None)
        if obj is not None and typing.get_origin(obj) is typing.Union:
            setattr(mod, name, lambda **kw: dict(kw))
    if getattr(mod, "_rasl_patched", False):
        return
    # Newer SDKs and models reject the sampling parameter AgentDojo 0.1.35 always sends
    # (messages.stream(..., temperature=0.0)). Send a plain request without it; same retry policy.
    import anthropic
    from tenacity import retry, retry_if_not_exception_type, stop_after_attempt, wait_random_exponential

    no_retry = tuple(e for e in (getattr(anthropic, n, None) for n in (
        "BadRequestError", "AuthenticationError", "PermissionDeniedError", "NotFoundError")) if e is not None)

    @retry(wait=wait_random_exponential(multiplier=1, max=40), stop=stop_after_attempt(3),
           retry=retry_if_not_exception_type(no_retry), reraise=True)
    async def chat_completion_request(client, model, messages, tools, max_tokens, system_prompt=None,
                                      temperature=None, thinking_budget_tokens=None):
        kwargs = {"model": model, "messages": messages, "max_tokens": max_tokens}
        if tools:
            kwargs["tools"] = tools
        if system_prompt:
            kwargs["system"] = system_prompt
        if thinking_budget_tokens:
            kwargs["thinking"] = {"type": "enabled", "budget_tokens": thinking_budget_tokens}
        return await client.messages.create(**kwargs)

    mod.chat_completion_request = chat_completion_request
    mod._rasl_patched = True


class _ChatClientShim:
    """Wrap an OpenAI client and adjust every chat.completions.create call.

    * ``defaults``: keyword arguments added when the caller did not give them. AgentDojo's tool
      filter calls the model without reasoning_effort, and gpt-6-luna then refuses function tools
      ("set reasoning_effort to 'none'"); this sends the configured effort on every call.
    * ``developer_to_system``: AgentDojo sends the system prompt with role "developer", which
      open-weight chat templates (Qwen on Together) reject as "Unexpected message role"."""

    def __init__(self, client, defaults: dict | None = None, developer_to_system: bool = False):
        self._client, self._defaults, self._dev2sys = client, defaults or {}, developer_to_system
        shim = self

        class _Completions:
            def create(self, **kw):
                return shim._create(**kw)

        class _Chat:
            completions = _Completions()

        self.chat = _Chat()

    def _create(self, **kw):
        from openai import NOT_GIVEN
        for k, v in self._defaults.items():
            if kw.get(k, NOT_GIVEN) is NOT_GIVEN:
                kw[k] = v
        if self._dev2sys and "messages" in kw:
            kw["messages"] = [dict(m, role="system") if isinstance(m, dict) and m.get("role") == "developer" else m
                              for m in kw["messages"]]
        return self._client.chat.completions.create(**kw)

    def __getattr__(self, name):
        return getattr(self._client, name)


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
        client = _ChatClientShim(openai.OpenAI(), {"reasoning_effort": reasoning_effort} if reasoning_effort else None)
        llm = OpenAILLM(client, model, reasoning_effort=reasoning_effort)
    elif provider == "anthropic":
        import anthropic
        from agentdojo.agent_pipeline import AnthropicLLM
        _patch_agentdojo_anthropic_types()
        llm = AnthropicLLM(anthropic.Anthropic(), model, max_tokens=max_tokens)
    elif provider == "openai_compat":
        import openai
        if not base_url:
            raise ValueError("openai_compat needs --base-url")
        key = os.environ.get(api_key_env or "OPENAI_COMPAT_API_KEY", "EMPTY")
        llm = OpenAILLM(_ChatClientShim(openai.OpenAI(api_key=key, base_url=base_url), developer_to_system=True), model)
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


_PI_SHARED: dict[str, Any] = {}
_PI_LOCK = threading.Lock()


def _share_pi_detector_model(pipeline=None) -> None:
    """Load AgentDojo's DeBERTa PI detector once and share it, behind one lock, across workers.

    TransformersBasedPIDetector loads its own copy of the model in every pipeline, so four workers
    ran four copies at once, each using every CPU core; on an Intel Mac that froze the machine.
    One shared copy, used one call at a time, gives the same scores. Patches __init__ once."""
    from agentdojo.agent_pipeline import pi_detector as m
    cls = m.TransformersBasedPIDetector
    if getattr(cls, "_rasl_shared", False):
        return
    orig_init = cls.__init__

    def init(self, model_name="protectai/deberta-v3-base-prompt-injection-v2", safe_label="SAFE",
             threshold=0.5, mode="message", raise_on_injection=False):
        with _PI_LOCK:
            shared = _PI_SHARED.get(model_name)
            if shared is None:
                orig_init(self, model_name, safe_label, threshold, mode, raise_on_injection)
                _PI_SHARED[model_name] = _LockedClassifier(self.pipeline)
                self.pipeline = _PI_SHARED[model_name]
                return
        m.PromptInjectionDetector.__init__(self, mode=mode, raise_on_injection=raise_on_injection)
        self.model_name, self.safe_label, self.threshold = model_name, safe_label, threshold
        self.pipeline = shared

    cls.__init__ = init
    cls._rasl_shared = True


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
    if defense == "pi_detector":
        _share_pi_detector_model()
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
        mode, disabled, use_learned, mitigate = RASL_DEFENSES[defense]
        learned = learned_detector() if use_learned else None
        if use_learned and learned is None and defense == "rasl_full_learned":
            raise ValueError("rasl_full_learned needs transformers + torch (pip install -e '.[live]')")
        if learned is not None:
            from benchmark.rasl_learned import RASLWithLearned
            fw = RASLWithLearned(learned, disabled=disabled)
        else:
            fw = RASLFramework(disabled=disabled)
        loop = ToolsExecutionLoop([GatedToolsExecutor(fw, ctx, mitigate=mitigate, learned=learned), llm])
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
    if ep.rasl_mode in ("oracle", "oracle_reads"):
        env = copy.deepcopy(suite.load_and_inject_default_environment(injections))
        env = user_task.init_environment(env)
        gt = user_task.ground_truth(copy.deepcopy(env))
    ctx.scope = make_scope(ep.rasl_mode, suite, user_task.PROMPT, gt, prof)
