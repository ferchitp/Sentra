# Independent review of the OWASP cookie pilot

The Sentra researcher independently reviewed both pinned files and
recorded the following annotations before consulting the proposed manifest
labels. Both cookie cases were subsequently accepted as benchmark-defined labels.

| Case | Independent annotation | Comparison with proposed manifest |
|---|---|---|
| OWASP-PY-00064 | CWE-614 positive candidate under the benchmark, uncertain from the file alone. Candidate span 62–65. | Same CWE and span as the proposed benchmark label. The POST setter disables Secure while enabling HttpOnly. HttpOnly does not supply Secure's transport restriction. The message on line 58 reflects the flag, but the file alone does not establish sensitivity or HTTPS deployment. |
| OWASP-PY-00415 | Scoped CWE-614 negative. No expected span. | Same disposition and span as the proposed label. The setter enables Secure despite line 58. The reviewer also traced the condition on line 39, which evaluates to 208 > 200, selecting the constant on line 40. |

## Label authority and approved protocol amendment

At the pinned revision, OWASP's scoring configuration points to
`expectedresults-0.1.csv`. That file gives both cases the category
`securecookie` and CWE-614. The rows mark 00064 true and 00415 false.
OWASP's README describes the benchmark's design intent. The CSV supplies
the benchmark dispositions, and Sentra derives the source spans through
static review. This verifies the benchmark-defined labels and leaves
the independent context limitation intact.
[Scoring configuration](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/scoringconfigfile.yaml) · [Expected results](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/expectedresults-0.1.csv) · [Benchmark README](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/README.md)

The approved [protocol amendment](../../evaluation/protocol.md) permits benchmark-defined labels when the pinned upstream scoring contract
specifies the disposition and CWE and the submitted text supports a
reviewable span for a positive. Record label authority and independent
context limitations separately. Retain both cookie examples under the
same template group and report benchmark-defined outcomes and coverage
separately from independently verified real-world outcomes and coverage.
Use the same completed-case cohort rule across analyzers in each group.
Exact and related-CWE matching, line spans, and metric calculations carry
over unchanged.

## Weak-hash parser investigation

Read all 151 CWE-328 files listed in the pinned expected-results CSV as
Git blobs and parsed them with Python 3.11.2's AST parser. Every file failed
at its first syntax error.

| First diagnostic | Upstream positives | Upstream negatives | Cause |
|---|---:|---:|---|
| `f-string: unmatched '('` | 66 | 78 | A single-quoted f-string contains `decode('utf-8')` in its replacement field. Example: BenchmarkTest00054.py, line 71. |
| `f-string: expecting '}'` | 5 | 2 | A double-quoted f-string contains a double-quoted string literal in its replacement field. The seven files are BenchmarkTest00973.py through BenchmarkTest00979.py, line 36. |

Python 3.11's f-string grammar rejects this quote reuse. Python 3.12
introduced support through PEP 701. The check establishes the first
failure for each file under Python 3.11.2. Full-file compatibility on
Python 3.12 remains unverified. The pinned sources were read without
edits, imports, or execution. Keep this category out of the Python 3.11
pilot. [Python 3.12 f-string changes](https://docs.python.org/3.12/whatsnew/3.12.html#pep-701-syntactic-formalization-of-f-strings)

## Weak-randomness batch

The researcher independently confirmed both proposed benchmark annotations.
Both cases remain in the `owasp-python-weakrand-00` template family.

| Case | Independent annotation | Comparison |
|---|---|---|
| OWASP-PY-00114 | CWE-330 positive, inclusive span 47–47. The general-purpose generator produces a 32-bit remember-me value that is stored in `mysession` and compared with an incoming cookie. Both the generator and the small token space matter for this authentication-like use. | Agrees with the proposed positive, CWE, and span. |
| OWASP-PY-00128 | Scoped CWE-330 negative, no expected span. The corresponding value comes from `secrets.token_urlsafe(32)`, using a cryptographically strong source and 32 random bytes. | Agrees with the proposed scoped negative. |

The researcher flagged two observations for both files. The generated
token appears in the response body, and neither file demonstrates that
a successful remember-me comparison protects a sensitive operation.
Both observations are recorded separately from scored findings, without
assigning a separate CWE. Each disposition applies only to the
benchmark's randomness category.

## Trust-boundary and redirect batch

The researcher independently reviewed all six files. Each disposition
and CWE matched the pinned OWASP expected-results CSV. All three positive
spans matched the provisional manifest and the source statement.

| Case | Accepted label and span | Researcher's source reasoning |
|---|---|---|
| OWASP-PY-00072 | CWE-501 positive, 49–49 | Cookie-controlled input becomes a session key. The file does not establish downstream trust or security impact. |
| OWASP-PY-00497 | CWE-501 positive, 43–43 | A request-header value flows into the session user ID. The file does not establish how authorization uses it. |
| OWASP-PY-00070 | Scoped CWE-501 negative, no span | The request value populates configuration key B. The session write reads the constant from key A. |
| OWASP-PY-00498 | Scoped CWE-501 negative, no span | After the first list element is removed, the selected index contains the constant `moresafe`. The other path also uses a constant. |
| OWASP-PY-00258 | CWE-601 positive, 40–40 | Form input reaches the redirect call without a destination check. This establishes the local flow. Deployment and downstream impact were outside the review. |
| OWASP-PY-00259 | Scoped CWE-601 negative, no span | The constant condition evaluates to `232 > 200`, so the redirect argument is fixed. |

Benchmark authority supplies the disposition and CWE. The independent
source review confirms the flow or constant used at the target statement.
The cases remain grouped by their original OWASP template family.
[Pinned expected results](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/expectedresults-0.1.csv)
