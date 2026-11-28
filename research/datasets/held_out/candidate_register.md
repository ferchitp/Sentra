# Held-out candidate register

Ten OWASP cases are recorded. Four are accepted and six are pending
independent review. Each status group is balanced by benchmark
disposition. The corpus remains unfrozen.

All benchmark label authority comes from the pinned OWASP scoring
contract. Group suffixes below are prefixed with `owasp-python-` in the
manifest. Spans are one-based and inclusive. The manifest records
raw SHA-256, byte and line counts, licensing, and full rationale
for each source.

| Pinned source | Status | Benchmark disposition | CWE | Span | Template group | Evidence limitation |
|---|---|---|---|---|---|---|
| [OWASP-PY-00064](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00064.py) | accepted | Positive | 614 | 62–65 | securecookie-00 | Scoped to the Secure flag. Sensitivity and HTTPS are unverified for the positive. |
| [OWASP-PY-00415](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00415.py) | accepted | Scoped negative | 614 | None | securecookie-00 | Scoped to the Secure flag. Sensitivity and HTTPS are unverified for the positive. |
| [OWASP-PY-00114](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00114.py) | accepted | Positive | 330 | 47–47 | weakrand-00 | Token display and protected-operation context are unscored. |
| [OWASP-PY-00128](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00128.py) | accepted | Scoped negative | 330 | None | weakrand-00 | Token display and protected-operation context are unscored. |
| [OWASP-PY-00258](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00258.py) | pending_review | Positive | 601 | 40–40 | redirect-00 | The file establishes the local control flow; deployment and any downstream impact are outside this annotation. |
| [OWASP-PY-00259](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00259.py) | pending_review | Scoped negative | 601 | None | redirect-00 | The negative is scoped to destination control at this redirect. |
| [OWASP-PY-00070](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00070.py) | pending_review | Scoped negative | 501 | None | trustbound-00 | The negative is scoped to request-derived data reaching the session write. |
| [OWASP-PY-00072](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00072.py) | pending_review | Positive | 501 | 49–49 | trustbound-00 | The file does not show which session keys other code trusts. |
| [OWASP-PY-00497](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00497.py) | pending_review | Positive | 501 | 43–43 | trustbound-00 | The file does not show a downstream authorization decision. |
| [OWASP-PY-00498](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00498.py) | pending_review | Scoped negative | 501 | None | trustbound-00 | The negative is scoped to this session write. |

## Selection and review

- For CWE-501, start with 00072 and 00070. The positive places
  request-derived data in a session key. The negative selects a
  separate constant-valued configuration entry. Then compare 00497
  and 00498, where the session value is respectively request-derived
  or constant after a collection operation. Review the session write
  spans and record application-context gaps independently.
- For CWE-601, compare 00258 and 00259. Trace whether the redirect
  destination can come from the form. Check the constant calculation
  on line 38 of the negative before deciding.
- Additional Secure flag and remember-me variants were deferred because
  they largely repeat patterns already represented. Redirect negatives
  relying on URL allowlist parsing were deferred because verifying the
  interpretation across parsers requires more context. CWE-328 remains
  excluded under Python 3.11.
- The six new files parse under Python 3.11.2 and are individually below
  16 KiB. The manifest tests check duplicate hashes and test against
  the four development files. Template variants stay clustered even
  when their raw hashes differ.

See the separate [advisory triage](advisory_triage.md).
