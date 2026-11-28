# Preliminary live scan demonstrations

These preliminary demonstrations use one synthetic source example. They are separate from formal evaluation and provide no estimate of detection accuracy, comparative performance, or typical latency.

## Standalone scans

Both Bandit and the LLM detected the hardcoded password placeholder on line 1.

| Analyzer | Line | CWE | Severity | Confidence |
|---|---:|---|---|---|
| Bandit | 1 | CWE-259 | LOW | MEDIUM |
| LLM | 1 | CWE-798 | HIGH | HIGH |

### Standalone LLM request

| Metric | Observed value |
|---|---|
| Model snapshot | `gpt-5.4-mini-2026-03-17` |
| Input tokens | 296 |
| Output tokens | 103 |
| Latency | 2.645 seconds |
| Reported usage cost | $0.000685500 USD |

## Hybrid scan

Both engines completed successfully. The local matcher combined the line 1
reports about the hardcoded password placeholder into one shared finding with
match reason `related_cwe`. The original ratings were preserved.

| Analyzer | Line | CWE | Severity | Confidence |
|---|---:|---|---|---|
| Bandit | 1 | CWE-259 | LOW | MEDIUM |
| LLM | 1 | CWE-798 | MEDIUM | HIGH |

| Metric | Observed value |
|---|---|
| Hybrid outcome | Complete |
| Total latency | 4.230 seconds |
| Matching rule version | `1.0.0` |
| Model snapshot | `gpt-5.4-mini-2026-03-17` |
| Input tokens | 296 |
| Output tokens | 102 |
| Reported usage cost | $0.000681000 USD |

The pinned LLM reported HIGH severity in the standalone run and MEDIUM
severity in the hybrid run. These are two observations from the same demo
input.

## Manual FastAPI verification

The project author verified the local API through Swagger using the synthetic
hardcoded password demonstration.

| Check | Observed result |
|---|---|
| `GET /health` | HTTP 200 with `{"status":"ok"}` |
| `POST /api/scan` in `bandit` mode | HTTP 200 with outcome `complete` |
| Finding | One hardcoded password finding, CWE-259 |
| Severity and confidence | LOW severity, MEDIUM confidence |
| Bandit latency | Approximately 0.35 seconds |

This was a manual functional check on a single local run. Bandit mode runs
locally and used no paid API requests.
