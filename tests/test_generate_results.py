"""Tests for Phase 7 reproducibility rendering (scripts/generate_results.py)."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))


def _load_module(name: str, relative_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generate_results = _load_module("generate_results", "scripts/generate_results.py")


def test_generate_results_writes_markdown_with_expected_sections():
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "generated.md"
        # main() parses sys.argv, so invoke it with a controlled argv.
        old_argv = sys.argv
        try:
            sys.argv = ["generate_results.py", "--out", str(out_path)]
            rc = generate_results.main()
        finally:
            sys.argv = old_argv
        assert rc == 0
        assert out_path.exists()
        text = out_path.read_text()
        assert "AUTO-GENERATED" in text
        assert "Benchmark: baselines vs. proposed system" in text
        assert "Weight-sensitivity sweep" in text
        assert "Threshold-sensitivity sweep" in text
        assert "Ablation study" in text
        assert "H1-H4 status" in text
        assert "Pending — not yet executed" in text


def test_fmt_handles_none_and_floats():
    assert generate_results._fmt(None) == "N/A"
    assert generate_results._fmt(0.5) == "0.500"
    assert generate_results._fmt(1.0, digits=1) == "1.0"
