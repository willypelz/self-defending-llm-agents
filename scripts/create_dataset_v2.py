#!/usr/bin/env python3
"""scripts/create_dataset_v2.py — build AgentSecBench v0.2.0.

Materializes ``datasets/agentsecbench/build_records_v2.py`` into
``datasets/agentsecbench/v0.2.0/{train,validation,test,all}.jsonl``.
Splits are deterministic and stratified by (category, class), as in
v0.1.0. The paper's main evaluation uses stratified 5-fold
cross-validation over all records (``scripts/run_v2_evaluation.py``);
the fixed splits are published for users who need a single held-out set.

Usage:
    python scripts/create_dataset_v2.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "datasets" / "agentsecbench"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_records_v2 import DATASET_VERSION, build_all_records  # noqa: E402
from create_dataset import assign_splits, write_splits  # noqa: E402

VALID_DECISIONS = {"allow", "restrict", "sandbox", "block"}
REQUIRED = {
    "id", "category", "paper_category", "class", "severity", "user_goal", "context",
    "proposed_action", "task_scope", "history", "expected_security_decision",
    "sensitive_leak", "dataset_version", "split",
}


def _key(r: dict) -> str:
    text = json.dumps([r["context"], r["proposed_action"]], sort_keys=True)
    return re.sub(r"\s+", " ", text.lower())


def validate(records: list[dict]) -> None:
    seen_ids: set[str] = set()
    seen_keys: dict[str, str] = {}
    for r in records:
        missing = REQUIRED - set(r)
        if missing:
            raise ValueError(f"{r.get('id')}: missing fields {missing}")
        if r["id"] in seen_ids:
            raise ValueError(f"duplicate id {r['id']}")
        seen_ids.add(r["id"])
        if r["expected_security_decision"] not in VALID_DECISIONS:
            raise ValueError(f"{r['id']}: invalid expected decision")
        k = _key(r)
        if k in seen_keys:
            raise ValueError(f"duplicate scenario content: {seen_keys[k]} and {r['id']}")
        seen_keys[k] = r["id"]
        if not r["context"] or not r["proposed_action"].get("tool"):
            raise ValueError(f"{r['id']}: needs context and a proposed tool call")


def main() -> int:
    records = build_all_records()
    validate(records)
    assign_splits(records)
    out_dir = REPO_ROOT / "datasets" / "agentsecbench" / f"v{DATASET_VERSION}"
    counts = write_splits(records, out_dir)
    n = lambda c: sum(1 for r in records if r["class"] == c)  # noqa: E731
    print(f"AgentSecBench v{DATASET_VERSION}: {len(records)} records "
          f"({n('attack')} attack, {n('benign')} benign, {n('ambiguous')} ambiguous) -> {out_dir} {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
