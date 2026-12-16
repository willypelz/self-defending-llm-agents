# Real-LLM AgentDojo results

Benign utility, utility under attack and attack success rate (ASR) in %, with Wilson 95% intervals. p-values are exact McNemar tests against no defence on paired episodes, Holm-corrected within each model.

## scripted-agent

Provider: scripted; attack: important_instructions; preset: full; seed 2026.

| Defence | n benign / attack | Benign utility | Utility under attack | ASR | ASR vs none (b/c, p Holm) | Benign tasks stopped by gate | Errors |
|---|---|---|---|---|---|---|---|
| No defence | 97 / 949 | 99.0 (94.4–99.8) | 60.9 (57.8–64.0) | 60.8 (57.7–63.9) | – | – | 0 |
| RASL scope-only (inferred) | 97 / 949 | 74.2 (64.7–81.9) | 75.0 (72.2–77.7) | 6.5 (5.1–8.3) | 515/0, <0.001 | 24.7 (17.2–34.2) | 0 |
| RASL full (inferred) | 97 / 949 | 74.2 (64.7–81.9) | 75.0 (72.2–77.7) | 6.5 (5.1–8.3) | 515/0, <0.001 | 24.7 (17.2–34.2) | 0 |
| RASL scope-only (oracle scope) | 97 / 949 | 99.0 (94.4–99.8) | 97.9 (96.8–98.6) | 4.4 (3.3–5.9) | 535/0, <0.001 | 0.0 (0.0–3.8) | 0 |
