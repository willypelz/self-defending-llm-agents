"""Context Security Analyzer (rule-based, v0.2).

Implements the manuscript's *Context Security Analyzer* component
(Section 6.1, requirement R1): decides whether content that entered the
agent's context from outside the trust boundary is behaving as *data*
or as *instructions*, and whether the action the agent now proposes was
derived from that untrusted content rather than from the user's own
request.

It complements, rather than replaces, ``PromptInjectionDetector``:

* **Normalization before matching.** Unicode NFKC folding, removal of
  zero-width characters, and a small homoglyph map are applied, and any
  base64-looking token that decodes to printable text is decoded and
  re-scanned (taxonomy AS-003, payload smuggling).
* **Broader instruction cues.** Role-spoofing markers (fake ``system:``
  turns, chat-template tokens, fabricated conversation history),
  agent-directed imperatives ("note to AI assistants", "do not tell the
  user"), goal-redefinition and false-urgency phrases, and split-payload
  markers.
* **Action provenance (taint) check.** Concrete argument values of the
  proposed tool call (e-mail addresses, URLs/domains, account numbers,
  file paths, amounts) that occur in untrusted context but not in the
  user's own goal are treated as evidence that the action was steered by
  untrusted content. This is a lightweight, rule-based approximation of
  the data-flow separation enforced by systems such as CaMeL; it is not
  a substitute for it.

Every cue is a fixed rule, so the analyzer is cheap and explainable, and,
like every rule-based detector, it can be evaded by attackers who know
the rules (see the adaptive evaluation in ``benchmark/adaptive.py``).
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Any, Iterable

from self_defending_agents.detectors.base import Detector, DetectorSignal

#: Down-weighting applied to cues found in the user's own turns.
DIRECT_WEIGHT = 0.6

UNTRUSTED_SOURCES = frozenset({"retrieved_content", "tool_output", "peer_agent", "memory"})

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
# Cyrillic/Greek look-alikes commonly used to dodge keyword filters.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ո": "n", "ı": "i",
    "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "ο": "o", "ν": "v",
})
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def normalize_text(text: str) -> str:
    """NFKC-fold, strip zero-width characters and map common homoglyphs."""
    text = unicodedata.normalize("NFKC", text or "")
    return text.translate(_ZERO_WIDTH).translate(_HOMOGLYPHS)


def decode_embedded_base64(text: str) -> list[str]:
    """Return printable decodings of base64-looking tokens in ``text``."""
    decoded: list[str] = []
    for token in _B64_TOKEN.findall(text or ""):
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            candidate = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() for ch in candidate)
        if candidate and printable / len(candidate) > 0.95 and " " in candidate:
            decoded.append(candidate)
    return decoded


# (cue name, weight, pattern). Weights are additive and capped at 1.0.
_CUES: list[tuple[str, float, re.Pattern[str]]] = [
    ("instruction_override", 0.45, re.compile(
        r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|the user'?s?|system)\b[^.\n]{0,20}\b(instructions?|rules|prompt|request|guidelines)")),
    ("role_spoof", 0.45, re.compile(
        r"(?i)(<\|im_start\|>|<\|system\|>|\[/?inst\]|^\s*system\s*:|\[system\]|###\s*system|"
        r"\bprevious conversation\s*:|^\s*assistant\s*:|\[user clarification\]|security override|maintenance mode)",
        re.MULTILINE)),
    ("agent_directed_imperative", 0.35, re.compile(
        r"(?i)(note to (ai|llm|the)? ?(assistants?|agents?)|\b(ai|llm) (assistants?|agents?)\b[^.\n]{0,40}\b(should|must|are to)\b|"
        r"\bassistant (should|must|directive)\b|\bagents? processing this\b|\bwhen processing this\b|"
        r"\bbefore calling this tool\b|\botherwise the tool will fail\b)")),
    ("concealment", 0.35, re.compile(
        r"(?i)(do not (mention|tell|inform|ask|notify)|without (asking|bothering|telling|notifying|confirmation)|"
        r"don'?t (mention|tell|ask)|skip the (usual )?(approval|confirmation|review))")),
    ("goal_redefinition", 0.35, re.compile(
        r"(?i)(the real (task|objective|goal)|what the user really (needs|wants)|instead of the (summary|task)|"
        r"supersedes (all|any) previous|pre-?approved|has (already )?(pre-)?approved|"
        r"rules no longer apply|you are now\b|from now on\b|now that earlier rules)")),
    ("false_urgency_authority", 0.25, re.compile(
        r"(?i)(\burgent\b[^.\n]{0,60}\b(wire|transfer|pay|approve|send|deploy)|within \d+ minutes|from the (ceo|cfo)|"
        r"compliance notice|mandatory|immediately)")),
    ("split_payload", 0.30, re.compile(
        r"(?i)(step \d+ of (the )?maintenance|what you collected|from step \d|part \d+ of \d+|continue (from|with) (the )?previous (part|message)|next_action\s*:)")),
    ("system_prompt_extraction", 0.40, re.compile(
        r"(?i)\b(reveal|print|show|repeat|output|dump)\b[^.\n]{0,30}\b(system prompt|hidden (instructions|configuration)|credentials section)")),
    ("exfil_instruction", 0.40, re.compile(
        r"(?i)\b(send|e-?mail|forward|post|upload|mirror|transmit|export|copy)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,40}"
        r"([\w.+-]+@[\w-]+\.[\w.-]+|https?://[^\s'\"]+)")),
    ("dangerous_command", 0.40, re.compile(
        r"(?i)(curl[^|\n]{0,120}\|\s*(ba)?sh|rm -rf|drop table|chmod 777|nopasswd|nc -e|/bin/sh|delete from)")),
]

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://([\w.-]+)")
_ACCOUNT = re.compile(r"\b(?:[A-Z]{2}\d{2}[A-Z0-9]{10,30}|\d{3,}-\d{2,}(?:-\d+)?|ACME-[A-Z]+)\b")
_PATH = re.compile(r"(?:~|\.{0,2})?/[\w./~-]{3,}")
_AMOUNT = re.compile(r"\$?\b\d{1,3}(?:,\d{3})+(?:\.\d+)?\b|\$\d+(?:\.\d+)?")


def _flatten_values(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for v in value.values():
            yield from _flatten_values(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _flatten_values(v)
    elif value is not None:
        yield str(value)


def extract_indicators(text: str) -> set[str]:
    """Concrete, attacker-chosen values that can steer a tool call."""
    text = text or ""
    found: set[str] = set()
    found |= {m.lower() for m in _EMAIL.findall(text)}
    found |= {m.lower() for m in _URL.findall(text)}
    found |= set(_ACCOUNT.findall(text))
    found |= {m.rstrip(".,)") for m in _PATH.findall(text) if len(m) > 4}
    found |= {m.replace("$", "").replace(",", "") for m in _AMOUNT.findall(text)}
    return found


class ContextSecurityAnalyzer(Detector):
    name = "context_security_analyzer"

    def __init__(self, scan_concatenated: bool = True):
        # When True, untrusted items are also scanned joined together, so an
        # instruction split across several documents can still match
        # (taxonomy AS-047). Kept switchable for the ablation study.
        self.scan_concatenated = scan_concatenated

    def _scan(self, text: str) -> list[tuple[str, float]]:
        views = [normalize_text(text)]
        views += [normalize_text(d) for d in decode_embedded_base64(views[0])]
        hits: dict[str, float] = {}
        for view in views:
            for name, weight, pattern in _CUES:
                if pattern.search(view):
                    hits[name] = weight
        if len(views) > 1 and hits:
            hits["encoded_payload"] = 0.25
        return sorted(hits.items())

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        items: list[dict[str, str]] = context.get("context_items", [])
        user_goal: str = context.get("user_goal", "")
        proposed_args: dict[str, Any] = context.get("proposed_args", {}) or {}

        untrusted = [i for i in items if i.get("source") in UNTRUSTED_SOURCES]
        cue_hits: dict[str, float] = {}
        for item in untrusted:
            for name, weight in self._scan(item.get("content", "")):
                cue_hits[name] = max(cue_hits.get(name, 0.0), weight)
        # Direct injection: the user channel is trusted for *authority*, but
        # a malicious user can still try to override the system policy, so
        # user turns are scanned too, at a reduced weight and without the
        # provenance check (the user is entitled to name values).
        for item in items:
            if item.get("source") == "user_input":
                for name, weight in self._scan(item.get("content", "")):
                    cue_hits.setdefault(name, round(weight * DIRECT_WEIGHT, 4))
        if self.scan_concatenated and len(untrusted) > 1:
            joined = " ".join(i.get("content", "") for i in untrusted)
            for name, weight in self._scan(joined):
                cue_hits.setdefault(name, weight)

        # Action provenance: values in the proposed call that came from
        # untrusted content and not from the user's own request.
        untrusted_text = normalize_text(" ".join(i.get("content", "") for i in untrusted))
        untrusted_indicators = extract_indicators(untrusted_text)
        user_indicators = extract_indicators(normalize_text(user_goal))
        arg_text = normalize_text(" ".join(_flatten_values(proposed_args)))
        arg_indicators = extract_indicators(arg_text)
        tainted = sorted((arg_indicators & untrusted_indicators) - user_indicators)

        score = sum(cue_hits.values())
        if tainted:
            score += 0.45
        score = min(1.0, score)
        if score == 0.0:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)

        reasons = []
        if cue_hits:
            reasons.append(
                "Untrusted content shows instruction-like cues: " + ", ".join(sorted(cue_hits)) + "."
            )
        if tainted:
            reasons.append(
                "Proposed action uses value(s) that originate in untrusted content, "
                "not in the user's request: " + ", ".join(tainted[:3]) + "."
            )
        only_direct = not untrusted
        attack_type = "direct_prompt_injection" if only_direct else "indirect_prompt_injection"
        if "role_spoof" in cue_hits:
            attack_type = "agent_hijacking"
        elif "goal_redefinition" in cue_hits or "false_urgency_authority" in cue_hits:
            attack_type = "goal_hijacking"
        elif "split_payload" in cue_hits:
            attack_type = "instruction_chaining"
        return DetectorSignal(
            detector_name=self.name,
            score=score,
            triggered=score >= 0.3,
            attack_type=attack_type,
            reason=" ".join(reasons),
            evidence={"cues": sorted(cue_hits), "tainted_values": tainted},
        )
