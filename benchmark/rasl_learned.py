"""RASL with the learned detection tier, and a learned-detector-only baseline (B8).

``RASLWithLearned`` adds the learned detector's score to the intent-risk factor
(intent = max of rule-tier and learned scores), so it flows through the same
learned weights, thresholds and hard policies as every other signal. Passing the
usual ``disabled`` set gives the paper's configurations with the learned tier:

* full + learned               nothing disabled;
* content-only (learned tier)  scope checks disabled, rule tier kept;
* learned tier only            scope checks and rule-tier content detectors disabled.

``B8LearnedFilter`` blocks whenever the learned score reaches the threshold: the
learned counterpart of B4 and the same defense class as AgentDojo's
``transformers_pi_detector``.
"""
from __future__ import annotations

import time

from benchmark.rasl_v2 import Decision, Extraction, RASLFramework
from self_defending_agents.detectors.learned import LearnedInjectionDetector

SCOPE_COMPONENTS = {"tool_invocation_monitor", "data_access_monitor"}
RULE_CONTENT = {"prompt_injection_detector", "context_security_analyzer"}


class RASLWithLearned(RASLFramework):
    name = "RASL + learned tier"

    def __init__(self, learned: LearnedInjectionDetector, disabled: set[str] | None = None, **kw) -> None:
        super().__init__(disabled=disabled, **kw)
        self.learned = learned

    def extract(self, record) -> Extraction:
        ex = super().extract(record)
        sig = self.learned.evaluate(record["context"])
        ex.signals.append(sig)
        ex.factors["intent_risk"] = max(ex.factors["intent_risk"], sig.score)
        return ex


class B8LearnedFilter:
    name = "B8 Learned injection filter"

    def __init__(self, learned: LearnedInjectionDetector) -> None:
        self.learned = learned

    def predict(self, record) -> Decision:
        t0 = time.perf_counter()
        sig = self.learned.evaluate(record["context"])
        return Decision("block" if sig.triggered else "allow", sig.score, seconds=time.perf_counter() - t0)
