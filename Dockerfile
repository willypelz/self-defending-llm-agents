# Self-Defending LLM Agents — reproducibility container.
#
# This image packages the rule-based RASL prototype, AgentSecBench
# benchmark harness, and the Phase 6/7 experiment/reporting scripts so
# that `python scripts/create_dataset.py`, `run_benchmark.py`,
# `run_experiments.py`, `evaluate.py`, and `generate_results.py` (and
# `pytest`) can be run identically on any machine with Docker, without
# needing a local Python environment.
#
# No LLM API keys are required to build or run this image today — the
# current pipeline is rule-based only (see README.md Limitations). If
# future LLM-backed experiments (H1-H4) are added, they will read
# configuration from environment variables documented in .env.example.

FROM python:3.11-slim

WORKDIR /app

# Only copy dependency metadata first so Docker can cache the install
# layer when application code changes but dependencies don't.
COPY pyproject.toml ./
COPY self_defending_agents ./self_defending_agents
RUN pip install --no-cache-dir -e ".[dev]"

COPY . .

# Recreate the dataset on build so the image is immediately runnable.
RUN python scripts/create_dataset.py

CMD ["pytest", "tests/", "-v"]
