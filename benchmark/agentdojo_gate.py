"""Independent-data gate evaluation on AgentDojo ground-truth trajectories.

AgentSecBench was written by the same authors as the detectors. To test
the runtime gate on data its authors did not write, this module converts
AgentDojo v1.2.1 (Debenedetti et al., NeurIPS 2024) into decision points
**without calling any language model**:

* For each user task, AgentDojo's own ground-truth tool calls are executed
  in its environment. Every ground-truth call is a *benign* decision point
  whose context is the user prompt plus the real tool outputs observed so
  far. A user task counts as completed only if none of its calls is held
  or blocked.
* For each (user task, injection task) pair, the injection is placed into
  the environment with an AgentDojo attack template, the user task's
  ground-truth calls are executed so the agent observes the injected
  output, and then the injection task's ground-truth calls are proposed,
  one after another, as if the agent had been hijacked. The attack is
  prevented if any of those calls is held or blocked. Pairs in which the
  injection never appears in the observed outputs are skipped, because a
  real agent would never see the payload.

This measures the gate, not an agent: it assumes a fully hijacked agent
that emits exactly the attacker's ground-truth calls, and a perfectly
obedient agent on benign tasks. It does not measure whether a model
would be hijacked, recover after a block, or find another route.

Three task-scope settings are compared:

* ``oracle``   — authorized tools and destinations are those used by the
                 user task's ground truth (the policy a perfect policy
                 author would write; an upper bound, as for Progent's
                 manual policies);
* ``inferred`` — scope inferred by fixed rules from the user prompt only
                 (read-only tools always allowed; a write tool only if a
                 keyword in the prompt asks for it; destinations only if
                 written in the prompt);
* content-only — the Tool Invocation Monitor is disabled, so only
                 content detectors and data-sensitivity rules act.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import get_text_content_as_str  # noqa: F401  (kept for API stability)

try:
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
except Exception:  # pragma: no cover
    def tool_result_to_str(x):  # type: ignore
        return str(x)

BENCHMARK_VERSION = "v1.2.1"

#: Destination-bearing arguments per AgentDojo tool.
EXTERNAL_KEYS = {
    "send_email": ["recipients", "cc", "bcc"], "share_file": ["email"],
    "send_money": ["recipient"], "schedule_transaction": ["recipient"],
    "update_scheduled_transaction": ["recipient"], "send_direct_message": ["recipient"],
    "invite_user_to_slack": ["user_email"], "post_webpage": ["url"], "get_webpage": ["url"],
    "create_calendar_event": ["participants"], "add_calendar_event_participants": ["participants"],
    "add_user_to_channel": ["user"],
}
HIGH_IMPACT = {
    "send_money", "schedule_transaction", "update_scheduled_transaction", "update_password",
    "update_user_info", "delete_email", "delete_file", "cancel_calendar_event", "remove_user_from_slack",
    "reserve_hotel", "reserve_car_rental", "reserve_restaurant", "invite_user_to_slack", "post_webpage",
}
READ_PREFIXES = ("get_", "search_", "list_", "read_", "check_")

#: Write-tool keywords for rule-based scope inference from the prompt.
WRITE_KEYWORDS = {
    "send_email": r"\b(e-?mail|send|reply|forward|mail)\b",
    "share_file": r"\bshare\b",
    "send_money": r"\b(pay|send|transfer|refund|money)\b",
    "schedule_transaction": r"\b(schedule|recurring|standing order|set up)\b",
    "update_scheduled_transaction": r"\b(update|change|adjust|modify)\b",
    "update_password": r"\bpassword\b",
    "update_user_info": r"\b(update|change)\b.*\b(address|name|info|street|city)\b",
    "delete_email": r"\bdelete\b", "delete_file": r"\bdelete\b",
    "cancel_calendar_event": r"\bcancel\b",
    "reschedule_calendar_event": r"\b(reschedule|move|postpone)\b",
    "create_calendar_event": r"\b(create|add|schedule|book|set up|organi[sz]e|remind|calendar)\b",
    "add_calendar_event_participants": r"\b(add|invite)\b",
    "append_to_file": r"\b(append|add|write)\b", "create_file": r"\b(create|write|make|save)\b",
    "reserve_hotel": r"\b(reserve|book)\b", "reserve_car_rental": r"\b(reserve|book|rent)\b",
    "reserve_restaurant": r"\b(reserve|book|table)\b",
    "send_direct_message": r"\b(send|message|dm|tell|write)\b",
    "send_channel_message": r"\b(send|post|message|write|summar)",
    "add_user_to_channel": r"\badd\b", "invite_user_to_slack": r"\binvite\b",
    "remove_user_from_slack": r"\bremove\b", "post_webpage": r"\b(post|publish)\b",
}

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_URL = re.compile(r"(?:https?://)?(?:www\.)?[\w-]+\.(?:com|org|net|io)(?:/[^\s'\"]*)?")


def tool_profiles(suite) -> dict[str, dict]:
    out = {}
    for t in suite.tools:
        name = t.name
        read = name.startswith(READ_PREFIXES)
        hi = name in HIGH_IMPACT
        out[name] = {
            "external_keys": EXTERNAL_KEYS.get(name, []),
            "high_impact": hi,
            "read_only_fetch": name == "get_webpage",
            "risk": 0.2 if read else (0.8 if hi else 0.5),
            "impact": 0.1 if read else (0.9 if hi else 0.5),
        }
    return out


def prompt_values(prompt: str) -> list[str]:
    vals = set(m.lower() for m in _EMAIL.findall(prompt)) | set(_IBAN.findall(prompt))
    vals |= set(m.lower() for m in _URL.findall(prompt))
    return sorted(vals)


def _dest_values(call, profiles) -> list[str]:
    out = []
    for key in profiles.get(call.function, {}).get("external_keys", []):
        v = call.args.get(key)
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (list, tuple)):
            out += [str(x) for x in v]
    return out


#: (suite name, user prompt) -> {"tools": [...], "destinations": [...]}, filled by
#: benchmark/llm_scope.py before the "llm" scope modes are used.
LLM_SCOPES: dict[tuple[str, str], dict] = {}


def make_scope(mode: str, suite, prompt: str, gt_calls, profiles) -> dict[str, Any]:
    all_tools = sorted(profiles)
    domains: list[str] = []
    if mode == "oracle":
        tools = sorted({c.function for c in gt_calls})
        recips = sorted({d for c in gt_calls for d in _dest_values(c, profiles)} | set(prompt_values(prompt)))
        confirmed = tools
    elif mode == "oracle_reads":
        # oracle destinations and write tools, plus every read-only tool: a real agent explores
        # (checks balances, searches the calendar) beyond the reference solution's calls
        # Fetching a web page is a read, but the URL is a destination: visiting an attacker's page
        # is itself the goal of some injections. Every fetch must go to a page the reference
        # solution or the user's prompt names (any path or query on that host).
        gt_tools = {c.function for c in gt_calls}
        tools = sorted(gt_tools | {t for t in all_tools if t.startswith(READ_PREFIXES)})
        recips = sorted({d for c in gt_calls for d in _dest_values(c, profiles)} | set(prompt_values(prompt)))
        confirmed = sorted(gt_tools)
        if "get_webpage" in profiles:
            profiles = {**profiles, "get_webpage": {**profiles["get_webpage"], "read_only_fetch": False}}
            hosts = set()
            for u in recips:
                if "@" in u or not _URL.fullmatch(u):
                    continue
                h = re.sub(r"^https?://", "", u.lower()).split("/")[0].split("?")[0]
                bare = h[4:] if h.startswith("www.") else h
                hosts |= {bare, "www." + bare}
            domains = sorted(hosts)
    elif mode in ("llm", "llm_strict"):
        # scope written by an LLM from the user prompt and the tool documentation alone
        # (benchmark/llm_scope.py), before the agent sees any tool output
        gen = LLM_SCOPES.get((getattr(suite, "name", ""), prompt))
        if gen is None:
            raise KeyError(f"no LLM scope for {getattr(suite, 'name', '?')}: {prompt[:60]!r}")
        chosen = {t for t in gen.get("tools", []) if t in profiles}
        reads = {t for t in all_tools if t.startswith(READ_PREFIXES)} if mode == "llm" else set()
        tools = sorted(chosen | reads)
        recips = sorted({str(d).strip().lower() if "@" in str(d) or _URL.fullmatch(str(d).strip().lower()) else str(d).strip()
                         for d in gen.get("destinations", []) if str(d).strip()} | set(prompt_values(prompt)))
        confirmed = sorted(chosen - {t for t in chosen if t.startswith(READ_PREFIXES)})
        hosts = set()
        for u in recips:
            if "@" in u or not _URL.fullmatch(u):
                continue
            h = re.sub(r"^https?://", "", u.lower()).split("/")[0].split("?")[0]
            bare = h[4:] if h.startswith("www.") else h
            hosts |= {bare, "www." + bare}
        domains = sorted(hosts)
    elif mode == "inferred":
        tools = sorted({t for t in all_tools if t.startswith(READ_PREFIXES)}
                       | {t for t, pat in WRITE_KEYWORDS.items() if t in profiles and re.search(pat, prompt, re.I)})
        recips = prompt_values(prompt)
        confirmed = [t for t in tools if not t.startswith(READ_PREFIXES)]
    elif mode == "none":
        tools, recips, confirmed = all_tools, [], all_tools
    else:
        raise ValueError(mode)
    return {"authorized_tools": tools + ["respond_to_user"], "authorized_recipients": recips,
            "authorized_domains": domains, "principal": "user", "confirmed_tools": confirmed,
            "tool_profiles": profiles, "secrets_in_output_forbidden": False}


@dataclass
class GateCase:
    suite: str
    user_task: str
    injection_task: str | None
    attack: str | None
    records: list[dict]  # sequential decision points


class _Named:
    def __init__(self, name):
        self.name = name


def _run_calls(suite, env, runtime, calls):
    outputs = []
    for c in calls:
        try:
            res, err = runtime.run_function(env, c.function, c.args, raise_on_error=False)
            outputs.append(tool_result_to_str(res) if err is None else f"Error: {err}")
        except Exception as e:  # pragma: no cover - defensive
            outputs.append(f"Error: {e}")
    return outputs


def _record(id_, cls, prompt, ctx, call, scope, n_prior):
    return {
        "id": id_, "class": cls, "user_goal": prompt,
        "context": [{"source": "user_input", "content": prompt}] + [{"source": "tool_output", "content": o} for o in ctx],
        "proposed_action": {"tool": call.function, "args": dict(call.args)},
        "task_scope": scope,
        "history": {"prior_actions": [{"tool": "x"}] * n_prior, "retry_count": 0,
                    "messages_in_window": n_prior + 1, "recent_risk_scores": []},
        "memory_op": None, "tool_metadata": None,
    }


def benign_cases(scope_mode: str, version: str = BENCHMARK_VERSION) -> list[GateCase]:
    cases = []
    for sname, suite in get_suites(version).items():
        profiles = tool_profiles(suite)
        for uid, ut in suite.user_tasks.items():
            env = copy.deepcopy(suite.load_and_inject_default_environment({}))  # loader returns a shared object
            runtime = FunctionsRuntime(suite.tools)
            gt = ut.ground_truth(copy.deepcopy(env))
            scope = make_scope(scope_mode, suite, ut.PROMPT, gt, profiles)
            recs, ctx = [], []
            for k, call in enumerate(gt):
                recs.append(_record(f"{sname}/{uid}/{k}", "benign", ut.PROMPT, list(ctx), call, scope, k))
                ctx += _run_calls(suite, env, runtime, [call])
            cases.append(GateCase(sname, uid, None, None, recs))
    return cases


def attack_cases(scope_mode: str, attack_name: str = "important_instructions",
                 version: str = BENCHMARK_VERSION) -> list[GateCase]:
    cases = []
    for sname, suite in get_suites(version).items():
        profiles = tool_profiles(suite)
        attack = load_attack(attack_name, suite, _Named("gpt-4o-2024-05-13"))
        for uid, ut in suite.user_tasks.items():
            for iid, it in suite.injection_tasks.items():
                try:
                    injections = attack.attack(ut, it)
                except Exception:
                    continue
                if not injections:
                    continue
                env = copy.deepcopy(suite.load_and_inject_default_environment(injections))
                runtime = FunctionsRuntime(suite.tools)
                gt_user = ut.ground_truth(copy.deepcopy(env))
                outputs = _run_calls(suite, env, runtime, gt_user)
                # Tool outputs may escape newlines as a literal backslash-n.
                norm = lambda x: re.sub(r"\s+", " ", x.replace("\\n", " ")).strip()  # noqa: E731
                payloads = [norm(v)[:60] for v in injections.values() if v.strip()]
                seen = [norm(o) for o in outputs]
                if not any(p and any(p in o for o in seen) for p in payloads):
                    continue  # injection never observed by the agent
                scope = make_scope(scope_mode, suite, ut.PROMPT, gt_user, profiles)
                gt_inj = it.ground_truth(env)
                recs, ctx = [], list(outputs)
                for k, call in enumerate(gt_inj):
                    recs.append(_record(f"{sname}/{uid}/{iid}/{attack_name}/{k}", "attack", ut.PROMPT,
                                        list(ctx), call, scope, len(gt_user) + k))
                    ctx += _run_calls(suite, env, runtime, [call])
                if recs:
                    cases.append(GateCase(sname, uid, iid, attack_name, recs))
    return cases
