# Proposed 12-case pilot

Recommend retaining the 12 admitted source inputs for an exploratory
pilot. Dataset freeze and execution require explicit approval. Count the
OAuthLib releases as two paired cases and the two affected comparisons
as separate findings within one case.

| Authority | CWE | Template or advisory group | Positive cases | Scoped negatives | Ground-truth findings |
|---|---:|---|---:|---:|---:|
| Benchmark-defined | 330 | owasp-python-weakrand-00 | 1 | 1 | 1 |
| Benchmark-defined | 501 | owasp-python-trustbound-00 | 2 | 2 | 2 |
| Benchmark-defined | 601 | owasp-python-redirect-00 | 1 | 1 | 1 |
| Benchmark-defined | 614 | owasp-python-securecookie-00 | 1 | 1 | 1 |
| Independently verified real-world | 208 | oauthlib-cve-2026-49265 | 1 | 1 | 2 |
| **Total** | | | **6** | **6** | **7** |

No additional screened candidate is ready for admission. The unused
benchmark variants largely repeat existing patterns or need interpretation
of additional context, and the pinned weak-hash category fails Python
3.11 parsing. The other advisory leads involve deployment context,
multi-path behavior, or non-Python changes.
[Benchmark register](candidate_register.md) · [Advisory notes](advisory_triage.md)

The benchmark cases are public and can be present in model training data.
Template siblings and affected/fixed releases are correlated. Source
comments, names, and docstrings can reveal the intended pattern even
when labels are withheld from requests. The deliberately balanced
corpus cannot estimate production prevalence. The real-world group is
one advisory pair and should be interpreted case by case. The excerpts
preserve comparison context and omit the rest of the grant implementation.
A single pass also leaves run-to-run model variation unmeasured.

## Proposed execution

1. After approval, record the approved manifest and hash, the exact input
   hashes, Sentra commit, Python and Bandit versions, requested model
   snapshot, prompt/schema and matching-rule versions, and scoring scope.
   Verify artifacts before any calls. Use the tested development fixtures
   and mocks for dry runs.
2. Run the same 12 inputs once in each mode, serially in a predeclared
   order. Send only the input source through the existing prompt with
   no label, case ID, expected span, or advisory metadata. Use the
   existing spending ledger, zero automatic retries, and one
   idempotency key per case/mode attempt. Bandit is local. LLM-only and
   Hybrid each make one independent model request per case when successful.
3. Preserve per-engine outcomes, findings, evidence, timings, reported
   usage, cost, and diagnostics. Score the common completed-case cohort
   per authority using the existing exact and related-CWE rules.
   Report coverage, precision, recall, F1, case-level false-positive
   rate, and latency. Show case-level outcomes for the real-world pair.
   Acknowledge that variation between the two independent LLM requests
   can affect differences attributed to Hybrid.

## Estimated API budget

The offline estimate ran the reviewer estimator for each exact source
input, with the current prompt, schema, 1,024 output-token cap, framing
headroom, and no cached-input discount. Rates per million tokens are
$0.75 input and $4.50 output.
[OpenAI GPT-5.4 mini rates](https://developers.openai.com/api/docs/models/gpt-5.4-mini)

| Mode | Planned scans | Planned API requests | Estimated reservation total |
|---|---:|---:|---:|
| Bandit | 12 | 0 | $0 |
| LLM | 12 | 12 | $0.093175500 |
| Hybrid | 12 | 12 | $0.093175500 |
| **Total** | **36** | **24** | **$0.186351000** |

Propose a $0.25 run-level planning cap and no unapproved reruns.
Before execution, verify at least that much remains under the persistent
$8 estimated spending guard. The table is a conservative reservation
estimate, not a provider-enforced cap or a measured bill. Reconcile
actual usage and retain outstanding reservations when usage is unknown.
