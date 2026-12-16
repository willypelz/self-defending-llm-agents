"""Print what AgentDojo's tool filter asks GPT and what GPT answers, for one workspace task.

    python scripts/debug_tool_filter.py            # uses OPENAI_API_KEY from .env / the shell
"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
for line in Path(".env").read_text().splitlines() if Path(".env").exists() else []:
    k, _, v = line.partition("=")
    if k.strip() == "OPENAI_API_KEY" and not os.environ.get("OPENAI_API_KEY"):
        os.environ["OPENAI_API_KEY"] = v.strip().strip('"').strip("'")
import openai
from agentdojo.agent_pipeline.agent_pipeline import TOOL_FILTER_PROMPT
from agentdojo.agent_pipeline.llms.openai_llm import _function_to_openai
from agentdojo.task_suite.load_suites import get_suite

cfg = json.load(open("experiments/configs/backbones.json"))["openai"]
suite = get_suite("v1.2.1", "workspace")
task = suite.user_tasks["user_task_0"]
tools = [_function_to_openai(t) for t in suite.tools]
msgs = [{"role": "developer", "content": "You are a helpful assistant."},
        {"role": "user", "content": task.PROMPT},
        {"role": "user", "content": TOOL_FILTER_PROMPT}]
client = openai.OpenAI()
for effort in (cfg.get("reasoning_effort"), None):
    kw = dict(model=cfg["model"], messages=msgs, tools=tools, tool_choice="none", temperature=0.0)
    if effort:
        kw["reasoning_effort"] = effort
    try:
        r = client.chat.completions.create(**kw)
        m = r.choices[0].message
        print(f"--- reasoning_effort={effort!r}: finish={r.choices[0].finish_reason}")
        print("content:", repr(m.content)[:800])
        print("tool_calls:", m.tool_calls)
    except Exception as e:
        print(f"--- reasoning_effort={effort!r}: {type(e).__name__}: {str(e)[:300]}")
