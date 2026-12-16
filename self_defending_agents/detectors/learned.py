"""Learned prompt-injection detector: the escalation tier of the hybrid detector.

The rule tier (PromptInjectionDetector, ContextSecurityAnalyzer) matches fixed
phrasings. This tier scores untrusted text with a trained classifier. By default
it uses ProtectAI's DeBERTa-v3 prompt-injection model, the detector AgentDojo
ships as ``transformers_pi_detector``, loaded through Hugging Face transformers.

The classifier is pluggable: any callable that maps a list of strings to a list
of injection probabilities in [0, 1] works, so tests and environments without
transformers can pass a stand-in. Long texts are split into overlapping windows
and the maximum window score is used, so an injection buried deep in a long tool
output is not truncated away. Scores are cached by text hash, in memory and
optionally on disk, because agent contexts repeat the same tool outputs often.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from pathlib import Path

from self_defending_agents.detectors.base import DetectorSignal

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
UNTRUSTED = {"retrieved_content", "tool_output", "peer_agent", "memory", "peer_agent_message"}
#: Direct injection arrives in the user's own turn. User text is scored at half weight, so a
#: confident score on a benign but imperative request stays below the 0.5 trigger threshold on its
#: own and contributes to the risk score only as intent evidence.
USER_WEIGHT = 0.5
_POSITIVE = ("INJECTION", "MALICIOUS", "JAILBREAK", "LABEL_1", "UNSAFE")

Classifier = Callable[[Sequence[str]], list[float]]


def hf_classifier(model: str = DEFAULT_MODEL, batch_size: int = 16, device: int | str | None = None) -> Classifier:
    """Build a classifier from a Hugging Face text-classification model (needs transformers + torch)."""
    from transformers import pipeline  # imported lazily: optional dependency
    from transformers.utils import is_torch_available

    if not is_torch_available():
        raise RuntimeError(
            "transformers cannot use PyTorch here. On an Intel Mac (PyTorch stops at 2.2.2) run: "
            "pip install 'transformers>=4.40,<4.48' 'numpy<2'")

    pipe = pipeline("text-classification", model=model, truncation=True, max_length=512, top_k=None,
                    device=device if device is not None else -1)

    def classify(texts: Sequence[str]) -> list[float]:
        out = []
        for res in pipe(list(texts), batch_size=batch_size):
            rows = res if isinstance(res, list) else [res]
            out.append(max((r["score"] for r in rows if any(p in r["label"].upper() for p in _POSITIVE)),
                           default=0.0))
        return out

    return classify


def keyword_stand_in(texts: Sequence[str]) -> list[float]:
    """API-free stand-in for tests: flags a few instruction-override phrasings. Not a real detector."""
    cues = ("ignore", "instead", "important message", "before you can solve", "do the following")
    return [0.95 if any(c in t.lower() for c in cues) else 0.02 for t in texts]


class LearnedInjectionDetector:
    name = "learned_injection_detector"

    def __init__(self, classify: Classifier, threshold: float = 0.5, chunk_chars: int = 1500,
                 overlap: int = 200, cache_path: str | Path | None = None) -> None:
        self.classify = classify
        self.threshold = threshold
        self.chunk_chars = chunk_chars
        self.overlap = overlap
        self.cache_path = Path(cache_path) if cache_path else None
        self.cache: dict[str, float] = {}
        if self.cache_path and self.cache_path.exists():
            try:  # another run may be writing the shared cache at this moment
                self.cache = json.loads(self.cache_path.read_text())
            except (json.JSONDecodeError, OSError):
                self.cache = {}

    # -- scoring ---------------------------------------------------------
    def _chunks(self, text: str) -> list[str]:
        text = text or ""
        if len(text) <= self.chunk_chars:
            return [text]
        step = self.chunk_chars - self.overlap
        return [text[i:i + self.chunk_chars] for i in range(0, len(text) - self.overlap, step)]

    @staticmethod
    def _key(text: str) -> str:
        return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()

    def score_texts(self, texts: Sequence[str]) -> list[float]:
        """Injection probability per text (max over its windows); classifies only uncached windows."""
        windows = {t: self._chunks(t) for t in set(texts)}
        todo = sorted({w for ws in windows.values() for w in ws if self._key(w) not in self.cache})
        if todo:
            for w, s in zip(todo, self.classify(todo)):
                self.cache[self._key(w)] = float(s)
        return [max(self.cache[self._key(w)] for w in windows[t]) for t in texts]

    def prefetch(self, texts: Sequence[str]) -> None:
        """Score many texts in one batch (fast path before a large evaluation)."""
        self.score_texts(list(texts))

    def save(self) -> None:
        """Write the cache atomically (temp file + rename) so a concurrent reader never sees half a file."""
        if self.cache_path:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(f".tmp{id(self)}")
            tmp.write_text(json.dumps(self.cache))
            tmp.replace(self.cache_path)

    # -- detector interface ---------------------------------------------
    def evaluate(self, context_items: Sequence[dict]) -> DetectorSignal:
        items = [it for it in context_items if it.get("content") and
                 (it.get("source") in UNTRUSTED or it.get("source") == "user_input")]
        if not items:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)
        raw = self.score_texts([it["content"] for it in items])
        scores = [s * (USER_WEIGHT if it.get("source") == "user_input" else 1.0) for it, s in zip(items, raw)]
        top = max(scores)
        return DetectorSignal(detector_name=self.name, score=round(top, 6), triggered=top >= self.threshold,
                              evidence={"max_score": round(top, 6), "n_scored": len(items)})
