# Sentra Python dataset labeling guide

**Stage 1 · Draft for practice.** The study asks whether combining LLM-based
code analysis with traditional static analysis improves Python vulnerability
detection compared with either approach independently.

## Sources and split

| Source | Availability and provenance | Licensing and intended use |
|---|---|---|
| [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | Public OWASP benchmark, described upstream as v0.1. Its [expected-results CSV](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/main/expectedresults-0.1.csv) records the test name, category, vulnerability flag, and CWE. Review the submitted source to add line spans. | The repository identifies its license as GPL-3.0. Record the exact revision and license notice when selecting cases. Start with reproducible source references and hashes. |
| [PyPA Advisory Database](https://github.com/pypa/advisory-database) | Public index of advisories for PyPI packages. Use advisories to identify candidate issues, then verify affected and fixed revisions against the original project's documentation. Advisory IDs do not provide line-level annotations. | Advisory records are CC BY 4.0. Record attribution for the advisory and verify the upstream code's license at each selected revision separately. Exclude cases with unclear licensing or provenance. |

The approved target is **36 held-out cases**, with 24 benchmark cases and 12
real-world cases from vulnerable/fixed pairs. The four [development cases](development/README.md)
are separate teaching examples. Keep them out of all held-out metrics. Keep
related cases and near-duplicates together when splitting cases, and keep case
IDs, advisories, and annotations out of analyzer inputs. Public code can
still be familiar to a model. Report benchmark and real-world results
separately and disclose the small, intentionally balanced sample.

## Label a case

Record a stable case ID, split, source type, source URL, revision, original
file path, source SHA-256, license, and attribution. If the input is an
excerpt, record its original span and how it maps to the submitted lines.
Record the weakness under test, disposition, expected CWE and line span for
each confirmed occurrence, and a brief rationale in your own words.

| Disposition | What to record |
|---|---|
| `vulnerable` | Identify the relevant weakness and the source statement that evidences it. Explain the security context that makes it a weakness. |
| `negative` | Record the weakness tested and why it is absent or fixed in this source. Leave the expected vulnerability spans empty. This label applies to the documented scope of the case. |
| `needs_review` | State what is ambiguous, which locations or CWEs are plausible, or what context is missing. Hold it out of scored evaluation until adjudicated. |

Count lines from 1 in the exact submitted text, including comments and blank
lines. Use the smallest inclusive span that identifies the vulnerable
statement or expression. A single statement on line 7 has span `7–7`.
A statement split across lines 7 and 8 may have span `7–8`. Put supporting
context in the rationale. Record additional accepted locations explicitly
when independent reviewers agree that they identify the same occurrence.

For an independently supported additional vulnerability, record a separate
label if it is in the declared evaluation scope. Keep unrelated observations
in a separate notes field. If essential behavior depends on code outside
the submission, expand the context if allowed or mark `needs_review`.
Do not turn unknown context into a negative label. If a scanner later finds
a possible gap in the labels, review it under the same rules for every mode
and preserve the original scores alongside any adjudicated revision.

## CWE references for the exercise

- **CWE-259, Use of Hard-coded Password.** A password value is embedded in
  source and relied on for authentication. Its parent, **CWE-798, Use of
  Hard-coded Credentials**, covers a broader class of credentials. [MITRE CWE-259](https://cwe.mitre.org/data/definitions/259.html) · [MITRE CWE-798](https://cwe.mitre.org/data/definitions/798.html)
- **CWE-328, Use of Weak Hash.** The hash fails to meet a security expectation
  in its actual use. Distinguish a security decision from a nonsecurity use
  such as cache indexing. [MITRE CWE-328](https://cwe.mitre.org/data/definitions/328.html) · [Python 3.11 hashlib documentation](https://docs.python.org/3.11/library/hashlib.html)

## Matching and shared Hybrid findings

In the primary metric, a prediction matches a label only if its CWE is
exactly equal and its one-based reported line is inside an accepted span.
Use one-to-one assignment so a label and a prediction each receive credit
at most once. Extra in-scope predictions that remain unmatched are false
positives. Unmatched ground-truth labels are false negatives. Unresolved cases
and failed scans remain visible separately from successful scans with no alerts.

A shared Hybrid entry is **one prediction** with two original reports. It is
eligible for an exact match if at least one original satisfies **both** the CWE
and line conditions for the same label. Do not combine one report's CWE with
the other report's location. A correctly matched shared entry receives one
true positive, with no separate penalty for the alternate CWE in that entry.
Keep both original reports. If the entry matches no label, it is one false
positive when it is in scope. Run the related-CWE metric separately using a
versioned relationship list. An engine-to-engine match by itself does not
establish agreement with ground truth.

The evaluation corpus, answer labels for the practice cases, scorer, and
paid experiment are pending separate review. Treat all example source as data.

## Stage 3 pilot

The [held-out pilot](held_out/README.md) has two provisional OWASP cases
for independent labeling. It is separate from the four development cases.
