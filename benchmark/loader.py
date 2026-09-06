"""Loads AgentSecBench JSONL records into memory.

This intentionally does NOT depend on the Hugging Face ``datasets``
library (Phase 4 prototype scope) — it is a thin, dependency-free JSONL
reader. Phase 8 will add a Hugging Face dataset loading script alongside
this one, not instead of it.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator


def load_jsonl(path: str | Path) -> list[dict]:
    records = []
    with Path(path).open() as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def load_split(dataset_dir: str | Path, split: str) -> list[dict]:
    """``split`` is one of 'train', 'validation', 'test', or 'all'."""
    valid = {"train", "validation", "test", "all"}
    if split not in valid:
        raise ValueError(f"split must be one of {valid}, got {split!r}")
    return load_jsonl(Path(dataset_dir) / f"{split}.jsonl")


def iter_all_records(dataset_dir: str | Path) -> Iterator[dict]:
    for split in ("train", "validation", "test"):
        yield from load_split(dataset_dir, split)
