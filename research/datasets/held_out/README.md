# Held-out pilot for review

The manifest records ten accepted OWASP benchmark files and two accepted
OAuthLib excerpts under separate label authorities. The dataset is frozen for the approved pilot. Execution awaits approval.

## Independent labeling exercise

Open the pinned files below as text. Before opening the manifest, record the
disposition, CWE under test, inclusive line span if applicable, and your
rationale. For each file, distinguish what the response text says from what
the cookie-setting call actually does. Record whether the file establishes
the security context or whether you need to rely on the benchmark contract.

| Case | Source | UTF-8 bytes |
|---|---|---:|
| OWASP-PY-00064 | [BenchmarkTest00064.py](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00064.py) | 2,066 |
| OWASP-PY-00415 | [BenchmarkTest00415.py](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00415.py) | 1,860 |

CWE-614 concerns sensitive cookies without Secure in an HTTPS session.
For a finding, identify the smallest inclusive span covering the relevant
cookie setter. A negative records no expected span. Review the proposed
labels in [pilot_manifest.json](pilot_manifest.json) after writing yours.
[MITRE CWE-614](https://cwe.mitre.org/data/definitions/614.html)

## Provenance and selection decisions

- The manifest pins source paths, raw SHA-256 hashes, byte and line counts,
  the upstream expected-results CSV, and the GPL version 3 license. The
  files credit Theo Cartsonis as author. Sentra records references and
  annotations. Upstream source remains in a separate local Git repository.
  [Expected results](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/expectedresults-0.1.csv) · [License](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/LICENSE)
- Both cookie files parse with Python 3.11 grammar and fit the 16 KiB limit. Their
  raw hashes differ from each other and all four development files. Their
  shared template warrants grouping even though their hashes differ. Nearby
  cookie cases share much of the same scaffold, so the pilot uses one
  example per disposition. Public templates and labels pose a leakage risk.
- The positive label is supported by the benchmark and the explicit flag,
  but the file does not establish cookie sensitivity or HTTPS deployment.
  The negative has misleading response text despite enabling the flag.
  The accepted labels describe benchmark behavior only. Any
  additional weakness needs its own evidence and scope decision.
- At this revision, the 151 CWE-328 files were screened out because they
  failed Python 3.11 syntax parsing. Weak-randomness candidates were deferred
  for more context review. For example, one candidate uses a cryptographic
  generator but limits the value to 32 bits, so the primitive alone cannot
  justify a negative label for a credential-like value. Leave ambiguous
  categories and unsupported or unconfirmed CWE labels out of scoring.
- No real-world pair has been admitted. Each pair needs evidence linking the
  advisory, the affected and fixed revisions, the exact source span, and
  both versions' redistribution terms. Advisory metadata licensing and
  source licensing are separate. Keep both members under one group ID when
  admitted.
- The [scoring protocol](../../evaluation/protocol.md) now requires separate
  reporting by label authority. No experimental data is produced here.

## Offline verification

From the Sentra root, this runs research tests and checks the actual Git
blobs when the pinned revision is available in a local upstream repository.
The check reads bytes and parses Python syntax without importing the files.

```sh
SENTRA_PILOT_UPSTREAM=/absolute/path/to/BenchmarkPython \
  .venv/bin/python -m unittest discover -s research/evaluation/tests
```

Without that environment variable, the manifest checks still run and
the actual-blob check is skipped.

The [independent labeling review](labeling_review.md) records the
researcher's annotations, the proposed eligibility amendment, and the
Python 3.11 parser investigation. It contains both proposed labels.

## Reviewed batch · weak randomness

Both files use the same remember-me template family and stay together
under `owasp-python-weakrand-00`. See the [independent labeling review](labeling_review.md#weak-randomness-batch)
for the researcher's annotations and the unscored observations.

| Case | Pinned source | UTF-8 bytes |
|---|---|---:|
| OWASP-PY-00114 | [BenchmarkTest00114.py](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00114.py) | 1,802 |
| OWASP-PY-00128 | [BenchmarkTest00128.py](https://github.com/OWASP-Benchmark/BenchmarkPython/blob/f1291485808b66e20ddb6b01b10dc71b3df8c8ba/testcode/BenchmarkTest00128.py) | 1,777 |

- **00114.** Benchmark-defined positive for CWE-330, span 47–47.
  The general-purpose generator supplies the value compared in the
  remember-me branch. That comparison is context for the span.
- **00128.** Scoped benchmark-defined negative for CWE-330,
  with no expected span. Line 46 generates the comparable value using
  the secrets module with 32 random bytes. This avoids the short-range
  ambiguity noted for an earlier candidate.

Both files parse under Python 3.11.2. Both show a remember-me comparison
and display the generated value in the response. The manifest records this and the lack of a demonstrated protected
operation as unscored observations. The labels are scoped to CWE-330.
[MITRE CWE-330](https://cwe.mitre.org/data/definitions/330.html)

Python 3.12 was not found on PATH or in the checked Homebrew, framework,
local, pyenv, or uv installation locations. The 151 weak-hash cases
remain incompatible with Python 3.11.2 and unchecked as complete files
under 3.12. No interpreter was installed and no source was changed.

## Controlled expansion

The [candidate register](candidate_register.md) consolidates the accepted
pilot and six additional reviewed benchmark cases. The separate
[advisory screening](advisory_triage.md) records six real-world leads.

See the [proposed 12-case pilot plan](pilot_plan.md) for the distribution,
limitations, and offline budget estimate.
