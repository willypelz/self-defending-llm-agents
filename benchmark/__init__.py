"""AgentSecBench benchmark harness package (Phase 4).

Provides a JSONL loader, a "system under test" adapter that reuses the
real Phase 3 detector/risk/policy/authorization components against
dataset records, and a metrics scorer implementing the scoring contract
in ``docs/benchmark_schema.md`` Section 5.
"""
