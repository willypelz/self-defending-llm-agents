"""Self-Defending LLM Agents — Runtime Security Framework (RASL).

This package contains the Phase 3 minimal prototype implementation. It
demonstrates the full lifecycle pipeline described in
``docs/architecture.md`` for a single attack scenario (AS-005, indirect
prompt injection via a retrieved web page) as required by the project
master plan's Phase 3 exit criteria:

    Agent -> Tool -> Attack -> Detection -> Risk Assessment -> Policy
    -> Mitigation -> Audit Log

The prototype intentionally uses a small, deterministic, scripted "agent
brain" (see ``self_defending_agents.agent.scripted_agent``) instead of a
real LLM API call, so that the demonstration and its tests are
reproducible without any external API key or network access. This is a
documented scope limitation, not a claim that RASL only works with
scripted agents — real-LLM integration is planned for Phase 5.
"""

__version__ = "0.1.0-prototype"
