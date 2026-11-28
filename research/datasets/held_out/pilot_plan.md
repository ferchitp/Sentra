# Frozen 12-case pilot

The 12 admitted source inputs are frozen for an exploratory pilot.
Execution still requires explicit approval. Count the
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

## Execution design

The [pilot lock](../../evaluation/pilot_lock.json) records the manifest
and implementation hashes, Python 3.11.2, Bandit 1.9.4, OpenAI SDK 3.60.0,
model snapshot `gpt-5.4-mini-2026-03-17`, prompt 1.0.0, matcher 1.0.0,
and CWE relationship rules 1.0.0. The runner records the checkout commit
and verifies the lock, exact sources, and ledger before collection.

For each case in ascending ID order, run Bandit once and invoke the LLM
reviewer once, sequentially. Both read the same source. The model receives
the existing review prompt and source without labels, case IDs, expected
spans, or advisory metadata added by the runner. Compute Hybrid locally
from the same captured findings with the frozen matcher. The 12 model
requests serve both LLM and Hybrid. The SDK uses zero automatic retries.

Capture original outcomes, findings, evidence, timing and available
usage and costs in the local ignored journal. A successful empty result
is a completed scan. An incomplete, refused, timed-out, or otherwise
failed response remains a failed LLM scan, and the runner moves to the
next case without retrying it. Hybrid is partial when exactly one engine
succeeds and failed when both fail. The spending guard reconciles reported
usage, including on incomplete responses, and retains a reservation when
potentially billable usage is unknown.

The fixed journal path is claimed exclusively before any scan and an
attempt marker is flushed before each reviewer invocation. A repeat or
concurrent launch fails if the journal exists. An interruption can leave
a started marker without a result. Treat that attempt as indeterminate,
preserve the journal and ledger, and stop for review. An interrupted run
has no final metric summary. Keep the journal with the ledger on the
execution machine to preserve the duplicate protection.

Report separate benchmark-defined and independently verified results
on the common completed-case cohort for each authority. Use existing
exact and related-CWE scoring. The pilot's in-scope predictions are the
admitted CWE families, direct relationships in the frozen table, and
reports with missing CWE. Apply this dataset-wide scope to every input
and mode. For shared results, either original can qualify for scope.
Retain out-of-scope predictions in the audit trail. Report finding-level
precision, recall and F1, scoped case-level false-positive rate, and
coverage. The real-world pair is descriptive.

Retain measured Bandit and LLM latency per case. Reconstruct sequential
Hybrid latency as Bandit latency plus LLM latency plus measured local
matching overhead. This excludes experiment journal overhead and
does not measure a live Hybrid endpoint request.

## Estimated API budget

The offline estimator used the exact inputs, current prompt and schema,
1,024 output-token cap, framing headroom, and no cached-input discount.
Standard rates per million tokens are $0.75 input and $4.50 output.
[OpenAI GPT-5.4 mini rates](https://developers.openai.com/api/docs/models/gpt-5.4-mini)

| Operation | Count | Incremental estimated reservation |
|---|---:|---:|
| Local Bandit scan | 12 | $0 |
| LLM reviewer request | 12 | $0.093175500 |
| Local Hybrid reconstruction | 12 | $0 |
| **Total API requests** | **12** | **$0.093175500** |

At offline preflight, $7.998633500 remained under the $8 local guard.
The aggregate reservation fits both that balance and the approved $0.25
planning ceiling. Preflight rechecks before execution. These figures
are estimates rather than a provider-enforced charge cap.

## Commands

Run from the Sentra root. Point the arguments to local Git repositories
containing the pinned upstream revisions. The command below performs
read-only preflight; it does not run analyzers or write a journal.

```sh
.venv/bin/python -m research.evaluation.run_pilot \
  --owasp-repo /tmp/sentra-pilot.FjtwE0/upstream \
  --oauthlib-repo /tmp/sentra-oauthlib-review-nov28
```

After execution approval, add `--execute` in the terminal configured with
`OPENAI_API_KEY`. Results are written to
`backend/.runtime/sentra-12-case-pilot-v1.jsonl`.
