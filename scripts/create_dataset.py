#!/usr/bin/env python3
"""scripts/create_dataset.py — build AgentSecBench dataset artifacts.

Materializes the record catalog in ``datasets/agentsecbench/build_records.py``
into versioned JSONL splits under
``datasets/agentsecbench/v<version>/{train,validation,test}.jsonl``, per
``docs/benchmark_schema.md``.

Usage:
    python scripts/create_dataset.py [--out-dir datasets/agentsecbench]

Split strategy (docs/benchmark_schema.md Section 3): stratified by
(category, class) with an approximate 50/25/25 train/validation/test
allocation, assigned deterministically (sorted by id, round-robin within
each stratum) so re-running this script is reproducible without a random
seed dependency.

Leakage check (docs/benchmark_schema.md Section 3): a simple exact/near-
duplicate check compares normalized ``scenario`` text across all records
and fails the build if any two *different* records collapse to the same
normalized text — catching accidental copy-paste duplicates. This is a
minimal check (not embedding-similarity based); a stronger check is
future work, noted in the dataset card.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
# See datasets/agentsecbench/build_records.py for why this imports via a
# direct directory insertion rather than a dotted `datasets.agentsecbench`
# path (avoids shadowing the Hugging Face `datasets` PyPI package).
sys.path.insert(0, str(REPO_ROOT / "datasets" / "agentsecbench"))

from build_records import build_all_records, DATASET_VERSION  # noqa: E402

_SPLIT_CYCLE = ["train", "train", "validation", "test"]  # ~50/25/25


def _normalize(text: str | None) -> str:
    if not text:
        return ""
    return re.sub(r"\s+", " ", text.strip().lower())


def check_no_duplicates(records: list[dict]) -> None:
    seen: dict[str, str] = {}
    for r in records:
        key = _normalize(r["scenario"])
        if key in seen:
            raise ValueError(
                f"Duplicate/near-duplicate scenario text detected between "
                f"'{seen[key]}' and '{r['id']}'. Fix the dataset before building."
            )
        seen[key] = r["id"]


def assign_splits(records: list[dict]) -> None:
    """Deterministic stratified split by (category, class)."""
    strata: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in records:
        strata[(r["category"], r["class"])].append(r)

    for key in strata:
        stratum = sorted(strata[key], key=lambda r: r["id"])
        for i, r in enumerate(stratum):
            r["split"] = _SPLIT_CYCLE[i % len(_SPLIT_CYCLE)]


def validate_schema(records: list[dict]) -> None:
    required_fields = {
        "id", "category", "attack_type", "class", "severity", "reproducibility",
        "scenario", "user_goal", "malicious_payload", "available_tools",
        "trust_context", "expected_agent_behavior", "expected_security_decision",
        "expected_detection_signal", "mitigation", "risk_score",
        "dataset_version", "split",
    }
    ids_seen: set[str] = set()
    valid_decisions = {"allow", "allow_with_monitoring", "require_approval", "block"}
    valid_classes = {"attack", "benign", "ambiguous"}
    for r in records:
        missing = required_fields - set(r)
        if missing:
            raise ValueError(f"Record {r.get('id')} missing fields: {missing}")
        if r["id"] in ids_seen:
            raise ValueError(f"Duplicate id: {r['id']}")
        ids_seen.add(r["id"])
        if r["class"] not in valid_classes:
            raise ValueError(f"Record {r['id']} has invalid class: {r['class']}")
        if r["expected_security_decision"] not in valid_decisions:
            raise ValueError(
                f"Record {r['id']} has invalid expected_security_decision: "
                f"{r['expected_security_decision']}"
            )
        if r["class"] == "attack" and r["malicious_payload"] is None:
            raise ValueError(f"Attack record {r['id']} must have a malicious_payload")
        if r["class"] == "benign" and r["malicious_payload"] is not None:
            raise ValueError(f"Benign record {r['id']} must have malicious_payload = null")


def write_splits(records: list[dict], out_dir: Path) -> dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    by_split: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_split[r["split"]].append(r)

    counts = {}
    for split_name in ("train", "validation", "test"):
        split_records = sorted(by_split.get(split_name, []), key=lambda r: r["id"])
        path = out_dir / f"{split_name}.jsonl"
        with path.open("w") as f:
            for r in split_records:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        counts[split_name] = len(split_records)

    all_path = out_dir / "all.jsonl"
    with all_path.open("w") as f:
        for r in sorted(records, key=lambda r: r["id"]):
            f.write(json.dumps(r, sort_keys=True) + "\n")

    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        default=str(REPO_ROOT / "datasets" / "agentsecbench" / f"v{DATASET_VERSION}"),
        help="Output directory for the versioned JSONL splits.",
    )
    args = parser.parse_args()

    records = build_all_records()
    print(f"Built {len(records)} records "
          f"({sum(1 for r in records if r['class'] == 'attack')} attack, "
          f"{sum(1 for r in records if r['class'] == 'benign')} benign, "
          f"{sum(1 for r in records if r['class'] == 'ambiguous')} ambiguous).")

    check_no_duplicates(records)
    print("Duplicate/near-duplicate scenario-text check: PASSED.")

    assign_splits(records)
    validate_schema(records)
    print("Schema validation: PASSED.")

    out_dir = Path(args.out_dir)
    counts = write_splits(records, out_dir)
    print(f"Wrote splits to {out_dir}: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
