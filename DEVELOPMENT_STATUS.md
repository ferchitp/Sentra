# Sentra development checkpoint

Phases 1 through 6 are complete for the prototype. The FastAPI backend passed
offline tests and manual verification in Swagger. The React, TypeScript, and
Vite landing page and integrated scanner dashboard are approved.

Cinthia implemented `AnalysisModePicker.tsx` as a controlled radio group for
Bandit, LLM, and Hybrid. Review confirmed all five component tests and the
frontend build passed.

| Phase | Completed work |
|---|---|
| 1. Project setup | Repository layout, Python 3.11 virtual environment, and local Git ignore rules. |
| 2. Static analysis | Bandit runner, shared `Finding` dataclass, parser, and tests for scan outcomes. |
| 3. LLM analysis | OpenAI smoke test, standalone reviewer with a pinned model, versioned prompt, schema validation, evidence, safe diagnostics, and a persistent spending ledger. |
| 4. Hybrid engine | Independent analyzer execution, deterministic matching, preservation of original reports and metadata, partial failure handling, and a successful live demo. |
| 5. FastAPI backend | Pydantic contracts, scan dispatch, in-memory retry protection, concurrency limits, localhost endpoints, Swagger, and offline API integration tests. Manual Swagger checks passed for health and a Bandit-only scan. |
| 6. Frontend | Landing page at `/`, responsive scanner at `/scan`, local Bandit default, cloud consent, and readable results with engine comparisons. The dashboard completed a real local Bandit scan against FastAPI. |

The [research notes](research/evaluation/preliminary_live_scan.md) record the
standalone and hybrid demos and the manual FastAPI verification. Both analyzers
found the hardcoded password placeholder on line 1 in the earlier demos. The
hybrid run combined their reports into one shared finding.

## Phase 6 verification

- All 15 frontend tests and all 120 offline backend tests passed. The
  production frontend build passed. Cloud tests used mocked responses.
- The browser dashboard sent its synthetic example to the local FastAPI
  Bandit endpoint. The scan completed with one Bandit-only finding on line 2,
  CWE-259, LOW severity, and MEDIUM confidence. The dashboard reported
  0.645 seconds for Bandit and 0.653 seconds total for this demonstration.
- The private [GitHub checkpoint](https://github.com/ferchitp/Sentra/commit/13a8f879ec605e89eda5ac876070794a997c4ebe)
  was verified at `13a8f87` on `main`. It preserves the earlier checkpoints,
  including Cinthia's picker implementation.

## Next review

All four revised Phase 7 development annotations matched their reference
labels. See the [labeling review](research/datasets/development/labeling_review.md).
Cinthia implemented the exact CWE and inclusive line-span predicate in
`research/evaluation/score.py`. Stage 2 adds deterministic offline scoring,
coverage reporting, and a [scoring protocol](research/evaluation/protocol.md).
The held-out corpus remains unfrozen and construction awaits approval.

The virtual environment is local in `.venv/`. Keep the existing budget ledger
at `backend/.runtime/llm_budget.sqlite3` to preserve spending history. API keys,
the environment, and runtime records belong outside Git.

## Phase 6 frontend design direction

- Use a professional enterprise cybersecurity aesthetic. The palette is deep
  navy (`#101344`), ocean blue (`#123D70`), turquoise (`#00D6C9`), ice white
  (`#F4F7FB`), and white (`#FFFFFF`).
- Build a landing page with a strong hero section, alternating content sections,
  generous whitespace, and an explanation of the research question and method.
- Build a separate interactive security scanner dashboard for submissions and
  results.
- Use responsive layouts and accessible typography.
- Publish only observed, properly labeled research results. Keep preliminary
  demonstrations separate from formal evaluation.
- Give the landing sections distinct backgrounds in this order. Use deep navy,
  white, light turquoise, ocean blue, ice white, turquoise, and deep navy for
  the hero, technology, workflow, research, about, call to action, and footer.
- Require explicit consent before sending code to cloud analysis. Keep source
  in memory for the current scanner session and API credentials on the backend.

## Phase 7 · Stage 3 held-out pilot

Two OWASP BenchmarkPython cases are ready for independent labeling review.
Their pinned source, upstream labels, licensing, hashes, line counts, and
proposed annotations are recorded in the
[held-out pilot](research/datasets/held_out/README.md). The research suite
passed all 17 tests with upstream Git blob verification enabled. Resume by
comparing the independent labels with the provisional annotations and
deciding whether the benchmark's cookie context is sufficient. Real-world
pairs and the remainder of the corpus are pending.

The researcher independently labeled both pilot files and traced the
effective cookie flag and the negative case's constant value. The
[independent review](research/datasets/held_out/labeling_review.md) records
the agreement with the benchmark labels, the positive's context
limitation, and a proposed protocol amendment for benchmark-defined
labels. Resume after review of that proposal.

The researcher approved the protocol amendment that separates
benchmark-defined labels from independently verified real-world labels.
Both cookie cases are accepted in their shared template family. Two
Python 3.11-compatible weak-randomness cases are pending independent
labeling review. Resume with that review before adding more cases.

The researcher independently confirmed the weak-randomness pair's
benchmark labels and spans. Both cases are accepted within their shared
template family. The manifest records the response-body token and
unverified protection context as unscored observations. Further dataset
construction awaits review.

The controlled expansion records ten OWASP cases across four CWE
families. Four reviewed pilot cases are accepted and six new cases
are pending. Review representatives for CWE-501 and CWE-601 using the
[consolidated register](research/datasets/held_out/candidate_register.md).
Six real-world advisories were screened, with none admitted yet.

The researcher independently confirmed all six CWE-501 and CWE-601
annotations. Ten benchmark-defined cases are now accepted. Deeper static
verification of the Flask CVE-2023-30861 release pair confirmed the source
change, hashes, license, and input size. The pair remains outside the
manifest pending scoring and context review.

The researcher approved exclusion of verified Flask CVE-2023-30861 from
the source-only evaluation. The advisory notes retain its pinned evidence
for future context-aware work. OAuthLib CVE-2026-49265 is the strongest
remaining lead. Both full files exceed the source limit, and a matched
excerpt pair is verified for independent review. No real-world case has
been admitted.

The researcher independently reviewed the OAuthLib excerpts and
identified line 49 as the S256 equality operator. The admission proposal
uses the complete inclusive expression span 47–49 and treats the two
comparisons as findings in one affected case. Offline checks verify
the source inputs and duplicate scoring. The pair awaits approval and
remains outside the manifest.

The researcher approved the OAuthLib pair. The manifest now includes
12 accepted cases across the two label authorities. The exact OAuthLib
excerpts and license are archived as text. Review the
[12-case pilot plan](research/datasets/held_out/pilot_plan.md) before
freezing the dataset or authorizing a paid run.

## Frozen pilot · offline preparation complete

The approved 12-case inputs, scoring, matcher and reviewer versions are
locked. The corrected design captures Bandit and LLM once per case and
reconstructs Hybrid from those captures. The offline preflight verified
the source artifacts and estimated $0.093175500 for 12 API requests.
Formal execution awaits approval. See the
[pilot plan](research/datasets/held_out/pilot_plan.md) for preflight,
the run journal, and how to handle interruptions.
