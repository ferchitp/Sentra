# Offline scoring protocol

## Inputs and coverage

Give each analysis mode the same case IDs and ground-truth labels. Each case
contains the scan outcome and original predictions. Use one ground-truth
label per independently confirmed occurrence, with a CWE and one or more
accepted one-based, inclusive line spans. An in-scope negative has no
ground-truth occurrences. Resolve ambiguous labels before scoring.

Supply predictions judged in scope under the same rules for all modes.
Retain in-scope predictions even if the reported CWE is missing. Keep an
audit trail of any out-of-scope exclusions. Development cases stay outside
the held-out dataset and all formal metrics.

For the primary comparison, take the intersection of completed case IDs
across Bandit, LLM, and Hybrid. Pass that cohort to each scoring run while
keeping all requested cases in its input. The scorer reports total,
complete, partial, failed, and scored case counts. Coverage is scored
cases divided by all requested cases. Partial and failed scans contribute
to outcome counts and retain their original reports for separate analysis.
A successfully completed scan with no predictions remains eligible.

## Matching

- **Exact.** One original report must have the expected CWE and a line
  inside an accepted span. A missing CWE cannot match.
- **Related.** Allow exact matches and direct relationships in Sentra's
  versioned CWE table, currently version `1.0.0`. The check is symmetric
  and uses the same line rule. Score this mode separately.
- **Shared Hybrid entries.** Count one prediction with two original
  reports. Either original can independently satisfy both conditions.
  Keep each original's CWE and location together.

Build candidate pairs between predictions and labels. The scorer follows
alternating paths to move earlier pairings when that frees a label for a
new prediction. This achieves maximum-cardinality, one-to-one matching.
Reported scores depend on the maximum match count, so rearranging the
predictions or labels cannot change the metrics. A shared entry earns at
most one match. Unmatched duplicates count as false positives.

## Measures

Aggregate counts across the scoring cohort before calculating ratios.

| Measure | Rule |
|---|---|
| True positives | Number of matched prediction-label pairs |
| False positives | In-scope predictions left unmatched |
| False negatives | Ground-truth labels left unmatched |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | 2 × TP / (2 × TP + FP + FN) |
| Case-level false-positive rate | Scored negative cases with at least one in-scope prediction / all scored negative cases |

A zero denominator is reported as undefined (`None` in Python). Render it
as unavailable in any report. Later experiment reports should present
exact and related-CWE metrics, counts, coverage, and latency separately.
This stage uses invented fixtures and produces no empirical results.
