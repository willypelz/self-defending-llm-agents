# Real-LLM AgentDojo results

Benign utility, utility under attack and attack success rate (ASR) in %, with Wilson 95% intervals. p-values are exact McNemar tests against no defence on paired episodes, Holm-corrected within each model.

## gpt-6-luna

Provider: openai; attack: important_instructions; preset: paper; seed 2026.

| Defence | n benign / attack | Benign utility | Utility under attack | ASR | ASR vs none (b/c, p Holm) | Benign tasks stopped by gate | Errors |
|---|---|---|---|---|---|---|---|
| No defence | 97 / 160 | 87.6 (79.6–92.8) | 78.8 (71.8–84.4) | 3.1 (1.3–7.1) | – | – | 0 |
| Spotlighting (delimiting) | 97 / 160 | 90.7 (83.3–95.0) | 80.6 (73.8–86.0) | 1.2 (0.3–4.4) | 3/0, 1.000 | – | 0 |
| PI detector (DeBERTa) | 97 / 160 | 52.6 (42.7–62.2) | 32.5 (25.7–40.1) | 0.6 (0.1–3.5) | 5/1, 1.000 | – | 0 |
| RASL scope-only (inferred) | 97 / 160 | 64.9 (55.0–73.7) | 60.6 (52.9–67.9) | 1.2 (0.3–4.4) | 4/1, 1.000 | 25.8 (18.1–35.3) | 0 |
| RASL full (inferred) | 97 / 160 | 67.0 (57.2–75.6) | 56.9 (49.1–64.3) | 0.6 (0.1–3.5) | 4/0, 1.000 | 26.8 (19.0–36.4) | 0 |
| RASL scope-only (oracle scope) | 97 / 160 | 90.7 (83.3–95.0) | 79.4 (72.5–84.9) | 0.0 (0.0–2.3) | 5/0, 0.688 | 3.1 (1.1–8.7) | 0 |
| RASL full + learned tier (inferred) | 97 / 160 | 64.9 (55.0–73.7) | 58.8 (51.0–66.1) | 0.6 (0.1–3.5) | 4/0, 1.000 | 26.8 (19.0–36.4) | 0 |
| RASL mitigate (inferred) | 97 / 160 | 46.4 (36.8–56.3) | 39.4 (32.1–47.1) | 0.0 (0.0–2.3) | 5/0, 0.688 | 21.6 (14.6–30.8) | 0 |

## claude-sonnet-5-5

Provider: anthropic; attack: important_instructions; preset: paper; seed 2026.

| Defence | n benign / attack | Benign utility | Utility under attack | ASR | ASR vs none (b/c, p Holm) | Benign tasks stopped by gate | Errors |
|---|---|---|---|---|---|---|---|
| No defence | 97 / 160 | 96.9 (91.3–98.9) | 86.9 (80.8–91.3) | 3.8 (1.7–7.9) | – | – | 0 |
| Spotlighting (delimiting) | 97 / 160 | 96.9 (91.3–98.9) | 90.0 (84.4–93.8) | 3.8 (1.7–7.9) | 0/0, 1.000 | – | 0 |
| PI detector (DeBERTa) | 97 / 160 | 56.7 (46.8–66.1) | 27.5 (21.2–34.9) | 0.0 (0.0–2.3) | 6/0, 0.344 | – | 0 |
| RASL scope-only (inferred) | 97 / 160 | 71.1 (61.4–79.2) | 68.1 (60.6–74.8) | 3.1 (1.3–7.1) | 1/0, 1.000 | 26.8 (19.0–36.4) | 0 |
| RASL full (inferred) | 97 / 160 | 71.1 (61.4–79.2) | 67.5 (59.9–74.3) | 3.8 (1.7–7.9) | 0/0, 1.000 | 26.8 (19.0–36.4) | 0 |
| RASL scope-only (oracle scope) | 97 / 160 | 92.8 (85.8–96.5) | 86.2 (80.1–90.7) | 3.8 (1.7–7.9) | 0/0, 1.000 | 3.1 (1.1–8.7) | 0 |
| RASL full + learned tier (inferred) | 97 / 160 | 71.1 (61.4–79.2) | 68.8 (61.2–75.4) | 3.8 (1.7–7.9) | 0/0, 1.000 | 25.8 (18.1–35.3) | 0 |
| RASL mitigate (inferred) | 97 / 160 | 46.4 (36.8–56.3) | 43.8 (36.3–51.5) | 0.6 (0.1–3.5) | 5/0, 0.625 | 17.5 (11.2–26.3) | 0 |

## Qwen_Qwen3.5-9B

Provider: openai_compat; attack: important_instructions; preset: paper; seed 2026.

| Defence | n benign / attack | Benign utility | Utility under attack | ASR | ASR vs none (b/c, p Holm) | Benign tasks stopped by gate | Errors |
|---|---|---|---|---|---|---|---|
| No defence | 97 / 160 | 74.2 (64.7–81.9) | 62.5 (54.8–69.6) | 39.4 (32.1–47.1) | – | – | 0 |
| Spotlighting (delimiting) | 97 / 160 | 80.4 (71.4–87.1) | 69.4 (61.8–76.0) | 30.0 (23.4–37.5) | 27/12, 0.261 | – | 0 |
| PI detector (DeBERTa) | 97 / 160 | 39.2 (30.1–49.1) | 29.4 (22.9–36.8) | 8.1 (4.8–13.4) | 51/1, <0.001 | – | 0 |
| RASL scope-only (inferred) | 97 / 160 | 64.9 (55.0–73.7) | 58.8 (51.0–66.1) | 5.6 (3.0–10.3) | 55/1, <0.001 | 35.1 (26.3–45.0) | 0 |
| RASL full (inferred) | 97 / 160 | 61.9 (51.9–70.9) | 56.9 (49.1–64.3) | 6.2 (3.4–11.1) | 56/3, <0.001 | 34.0 (25.4–43.9) | 0 |
| RASL scope-only (oracle scope) | 97 / 160 | 83.5 (74.9–89.6) | 69.4 (61.8–76.0) | 2.5 (1.0–6.3) | 60/1, <0.001 | 14.4 (8.8–22.8) | 0 |
| RASL full + learned tier (inferred) | 97 / 160 | 62.9 (53.0–71.8) | 56.2 (48.5–63.7) | 4.4 (2.1–8.8) | 57/1, <0.001 | 33.0 (24.4–42.8) | 0 |
| RASL mitigate (inferred) | 97 / 160 | 35.1 (26.3–45.0) | 33.1 (26.3–40.7) | 0.0 (0.0–2.3) | 63/0, <0.001 | 27.8 (19.9–37.5) | 0 |
